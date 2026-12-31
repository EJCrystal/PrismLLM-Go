package gateway

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestWebSearchResponsesStream(t *testing.T) {
	db := testdb.Open(t)
	var searches, rounds atomic.Int32
	searx := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		searches.Add(1)
		if r.URL.Path != "/search" || r.URL.Query().Get("q") != "Paris weather" || r.URL.Query().Get("format") != "json" {
			t.Errorf("unexpected SearxNG query %s", r.URL)
		}
		httpapi.JSON(w, 200, fields{"results": []fields{{"url": "https://example.org/weather", "title": "Forecast", "content": "Sunny, 21 C"}}})
	}))
	defer searx.Close()
	t.Setenv("WEB_SEARCH_ENABLED", "true")
	t.Setenv("WEB_SEARCH_PROVIDER", "searxng")
	t.Setenv("WEB_SEARCH_BASE_URL", searx.URL)
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	t.Setenv("COOKIE_SECURE", "false")
	t.Setenv("ADMIN_USERNAME", "admin")
	password := rand.Text()
	t.Setenv("ADMIN_PASSWORD", password)
	s, err := newServer(t.Context(), db, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.transport.CloseIdleConnections)
	if err = s.admin.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	g := gatewayTest{T: t, url: server.URL, client: server.Client()}
	g.client.Timeout = 10 * time.Second
	g.client.Jar, _ = cookiejar.New(nil)
	g.call("POST", "/admin/api/login", fields{"username": "admin", "password": password}, 200)
	g.key = g.create("client-keys", fields{"name": "search-test", "dailyRequestLimit": 1})["key"].(string)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ToolChoice json.RawMessage `json:"tool_choice"`
			Tools      []struct{ Function struct{ Name string } }
			Messages   []struct {
				Role       string
				ToolCallID string `json:"tool_call_id"`
				Content    json.RawMessage
			}
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			t.Error(err)
			return
		}
		if r.URL.Path != "/chat/completions" {
			t.Errorf("unexpected path: %s", r.URL.Path)
		}
		switch rounds.Add(1) {
		case 1:
			if len(req.Tools) != 1 || req.Tools[0].Function.Name != "web_search" || (!bytes.Contains(req.ToolChoice, []byte(`"web_search"`)) && string(req.ToolChoice) != `"required"`) {
				t.Errorf("expected forced web_search, got tools=%v choice=%s", req.Tools, req.ToolChoice)
			}
			call := fields{"id": "search_1", "type": "function", "function": fields{"name": "web_search", "arguments": `{"query":"Paris weather"}`}}
			assistant := fields{"role": "assistant", "content": nil, "tool_calls": []fields{call}}
			httpapi.JSON(w, 200, fields{"choices": []fields{{"message": assistant, "finish_reason": "tool_calls"}}, "usage": fields{"prompt_tokens": 5, "completion_tokens": 4}})
		case 2:
			found := false
			for _, message := range req.Messages {
				if message.Role == "tool" && message.ToolCallID == "search_1" && bytes.Contains(message.Content, []byte("Sunny, 21 C")) {
					found = true
				}
			}
			if !found {
				t.Error("missing SearxNG result for search_1")
			}
			assistant := fields{"role": "assistant", "content": "Paris is sunny."}
			httpapi.JSON(w, 200, fields{"choices": []fields{{"message": assistant, "finish_reason": "stop"}}, "usage": fields{"prompt_tokens": 15, "completion_tokens": 6}})
		default:
			t.Error("unexpected extra model round")
			http.Error(w, "too many rounds", 400)
		}
	}))
	defer upstream.Close()
	g.create("channels", fields{
		"name": "search", "enabled": true, "baseUrl": upstream.URL,
		"protocols": []string{"chat_completions"}, "models": []string{"search-model"},
		"keys": []fields{{"name": "search-key", "credential": "test-key", "models": []string{"search-model"},
			"rateLimit": fields{"enabled": true, "dailyRequestLimit": 2}}},
	})
	body := g.call("POST", "/v1/responses", fields{"model": "search-model", "input": "Weather in Paris?", "tools": []fields{{"type": "web_search"}}, "stream": true}, 200)
	if rounds.Load() != 2 || searches.Load() != 1 {
		t.Fatalf("model calls = %d, searches = %d", rounds.Load(), searches.Load())
	}
	var text strings.Builder
	var completed int
	for line := range bytes.Lines(body) {
		payload, ok := bytes.CutPrefix(line, []byte("data:"))
		if !ok {
			continue
		}
		var event struct {
			Type, Delta string
			Response    struct{ Usage map[string]int }
		}
		if err := json.Unmarshal(payload, &event); err != nil {
			t.Fatalf("bad SSE event %q: %v", line, err)
		}
		switch event.Type {
		case "response.output_text.delta":
			text.WriteString(event.Delta)
		case "response.completed":
			completed++
			usage := event.Response.Usage
			if usage["input_tokens"] != 20 || usage["output_tokens"] != 10 || usage["total_tokens"] != 30 {
				t.Errorf("combined usage = %v", usage)
			}
		}
	}
	if completed != 1 || text.String() != "Paris is sunny." {
		t.Fatalf("unexpected Responses SSE: %s", body)
	}
	var tokens int
	if err := db.QueryRow("select total_tokens from request_logs where status_code=200").Scan(&tokens); err != nil || tokens != 30 {
		t.Fatalf("logged tokens = %d, err = %v", tokens, err)
	}
	for _, ledger := range []struct {
		query string
		want  int
	}{
		{"select requests,tokens from channel_key_daily_usage", 2},
		{"select requests,tokens from client_key_quota_usage", 1},
	} {
		var calls int
		if err := db.QueryRow(ledger.query).Scan(&calls, &tokens); err != nil || calls != ledger.want || tokens != 30 {
			t.Errorf("%s: calls=%d tokens=%d err=%v", ledger.query, calls, tokens, err)
		}
	}
}
