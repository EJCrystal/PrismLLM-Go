package gateway

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestGatewayUpstreamRequestHeaders(t *testing.T) {
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	t.Setenv("COOKIE_SECURE", "false")
	t.Setenv("ADMIN_USERNAME", "admin")
	password := rand.Text()
	t.Setenv("ADMIN_PASSWORD", password)
	s, err := newServer(t.Context(), testdb.Open(t), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.transport.CloseIdleConnections)
	if err := s.admin.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(s.Handler())
	t.Cleanup(server.Close)
	g := gatewayTest{T: t, url: server.URL, client: server.Client()}
	g.client.Timeout = 10 * time.Second
	g.client.Jar, _ = cookiejar.New(nil)
	g.call("POST", "/admin/api/login", fields{"username": "admin", "password": password}, 200)
	g.key = g.create("client-keys", fields{"name": "upstream headers"})["key"].(string)

	type headers struct{ version, beta, accept, key string }
	observed := make(chan headers, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case observed <- headers{r.Header.Get("Anthropic-Version"), r.Header.Get("Anthropic-Beta"), r.Header.Get("Accept"), r.Header.Get("X-Api-Key")}:
		default:
			t.Error("unexpected additional upstream request")
		}
		var body struct{ Stream bool }
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		switch {
		case r.URL.Path == "/chat/completions":
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"hello\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
		case body.Stream:
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"id\":\"msg_test\",\"usage\":{\"input_tokens\":2}}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
		default:
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, "{\"id\":\"msg_test\",\"type\":\"message\",\"role\":\"assistant\",\"content\":[],\"stop_reason\":\"end_turn\",\"usage\":{\"input_tokens\":2,\"output_tokens\":1}}")
		}
	}))
	t.Cleanup(upstream.Close)

	for _, tc := range []struct {
		name, protocol      string
		stream, passthrough bool
		version, beta       string
		overrides           fields
		want                headers
	}{
		{name: "messages", protocol: "messages", version: "2024-10-01", beta: "caller-beta", want: headers{"2024-10-01", "caller-beta", "", "provider-test"}},
		{name: "messages-default", protocol: "messages", stream: true, want: headers{"2023-06-01", "", "text/event-stream", "provider-test"}},
		{name: "messages-overrides", protocol: "messages", stream: true, version: "2024-10-01", beta: "caller-beta",
			overrides: fields{"headers": fields{"anthropic-version": nil, "anthropic-beta": "channel-beta", "accept": "application/custom"}},
			want:      headers{"", "channel-beta", "application/custom", "provider-test"}},
		{name: "messages-passthrough", protocol: "messages", stream: true, passthrough: true, beta: "caller-beta", want: headers{"", "caller-beta", "application/client", "provider-test"}},
		{name: "other-protocol", protocol: "chat_completions", stream: true, version: "2024-10-01", beta: "caller-beta", want: headers{"", "", "text/event-stream", ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			auth, path := "anthropic", "/v1/messages"
			if tc.protocol == "chat_completions" {
				auth, path = "bearer", "/v1/chat/completions"
			}
			g.create("channels", fields{"name": tc.name, "baseUrl": upstream.URL, "credential": "provider-test", "authType": auth,
				"protocols": []string{tc.protocol}, "models": []string{tc.name}, "requestPassthrough": tc.passthrough, "requestOverrides": tc.overrides})
			body, err := json.Marshal(fields{"model": tc.name, "stream": tc.stream, "max_tokens": 32, "messages": []fields{{"role": "user", "content": "hi"}}})
			if err != nil {
				t.Fatal(err)
			}
			req, err := http.NewRequestWithContext(t.Context(), "POST", g.url+path, bytes.NewReader(body))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Authorization", "Bearer "+g.key)
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/client")
			req.Header.Set("Anthropic-Version", tc.version)
			req.Header.Set("Anthropic-Beta", tc.beta)
			res, err := g.client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer res.Body.Close()
			data, err := io.ReadAll(res.Body)
			if err != nil || res.StatusCode != http.StatusOK {
				t.Fatalf("upstream request returned %d: %s (%v)", res.StatusCode, data, err)
			}
			select {
			case got := <-observed:
				if got != tc.want {
					t.Fatalf("upstream headers = %+v, want %+v", got, tc.want)
				}
			default:
				t.Fatal("no upstream request observed")
			}
		})
	}
}
