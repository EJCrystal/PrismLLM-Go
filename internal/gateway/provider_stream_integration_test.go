package gateway

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

// TestProviderStreamFailover exercises the HTTP commit boundary with two real
// route candidates, including setup frames that must stay on the failed attempt.
func TestProviderStreamFailover(t *testing.T) {
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	t.Setenv("MAX_ATTEMPTS", "2")
	s, err := newServer(t.Context(), testdb.Open(t), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.transport.CloseIdleConnections)
	mux := http.NewServeMux()
	s.registerProxy(mux)
	s.registerChannels(mux)
	s.clients.Register(mux)
	s.routing.Register(mux)
	server := httptest.NewServer(mux)
	defer server.Close()
	g := gatewayTest{T: t, url: server.URL, client: server.Client()}
	g.client.Timeout = 10 * time.Second
	g.key = g.create("client-keys", fields{"name": "stream tester"})["key"].(string)
	for _, p := range []string{protocol.Messages, protocol.Gemini} {
		for _, scenario := range []string{"retry", "single", "committed", "invalid"} {
			t.Run(p+"/"+scenario, func(t *testing.T) {
				alias := p + "-" + scenario
				endpoint := "/v1/messages"
				request := fields{"model": alias, "messages": []fields{}, "max_tokens": 128, "stream": true}
				setup := `data: {"type":"message_start","message":{"id":"primary"}}`
				token := `data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"started"}}`
				problem := `data: {"type":"error","error":{"type":"overloaded_error","message":"failed"}}`
				success := `data: {"type":"message_stop"}`
				if scenario == "invalid" {
					problem = strings.Replace(problem, "overloaded_error", "invalid_request_error", 1)
				}
				if p == protocol.Gemini {
					endpoint = "/v1beta/models/" + alias + ":streamGenerateContent"
					request = fields{"contents": []fields{}}
					setup = `data: {"responseId":"primary"}`
					token = `data: {"candidates":[{"content":{"parts":[{"text":"started"}]}}]}`
					problem = `data: {"error":{"code":503,"message":"failed"}}`
					if scenario == "invalid" {
						problem = strings.Replace(problem, "503", "400", 1)
					}
					success = `data: {"candidates":[{"finishReason":"STOP"}]}`
				}
				var calls atomic.Int32
				upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					w.Header().Set("Content-Type", "text/event-stream")
					if strings.HasPrefix(r.URL.Path, "/backup/") {
						fmt.Fprintf(w, ": backup\n\n%s\n\n", success)
						return
					}
					fmt.Fprintf(w, ": heartbeat\n\n%s\n\n", setup)
					if scenario == "committed" {
						fmt.Fprintf(w, "%s\n\n", token)
					}
					fmt.Fprintf(w, "%s\n\n", problem)
				}))
				defer upstream.Close()
				channel := func(path string) string {
					return g.create("channels", fields{"name": alias + path, "baseUrl": upstream.URL + "/" + path, "credential": "test", "protocols": []string{p}, "models": []string{alias}})["id"].(string)
				}
				primary := channel("primary")
				if scenario != "single" {
					g.call("PUT", "/admin/api/model-routes", fields{"modelId": alias, "preferredChannelIds": []string{primary, channel("backup")}, "expectedRevision": 0}, 200)
				}
				body := string(g.call("POST", endpoint, request, 200))
				if scenario == "retry" {
					if calls.Load() != 2 || body != ": backup\n\n"+success+"\n\n" {
						t.Fatalf("retry made %d calls and returned %q", calls.Load(), body)
					}
				} else if calls.Load() != 1 || !strings.Contains(body, problem) || !strings.Contains(body, setup) {
					t.Fatalf("expected original stream, got %d calls and %q", calls.Load(), body)
				}
			})
		}
	}
}
