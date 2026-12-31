package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/store"
	"github.com/gorilla/websocket"
)

// Exercise the original migrations twice and isolate each run in a fresh schema.
func gatewayDatabase(t *testing.T) *sql.DB {
	t.Helper()
	dsn := os.Getenv("PRISM_TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("set PRISM_TEST_DATABASE_URL to a PostgreSQL test database")
	}
	address, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { admin.Close() })
	schema := "prism_test_" + strings.ReplaceAll(newID(), "-", "")
	if _, err = admin.Exec("create schema " + schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.Exec("drop schema " + schema + " cascade"); err != nil {
			t.Error(err)
		}
	})
	query := address.Query()
	query.Set("search_path", schema)
	address.RawQuery = query.Encode()
	db, err := store.Open(context.Background(), address.String(), "", "")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	if err = store.Migrate(context.Background(), db); err != nil {
		t.Fatal(err)
	}
	return db
}

type gatewayTest struct {
	*testing.T
	client         *http.Client
	url, csrf, key string
}

func (g *gatewayTest) call(method, path string, input any, status int) []byte {
	g.Helper()
	data, err := json.Marshal(input)
	if err != nil {
		g.Fatal(err)
	}
	req, err := http.NewRequest(method, g.url+path, bytes.NewReader(data))
	if err != nil {
		g.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	if strings.HasPrefix(path, "/admin/") {
		req.Header.Set("X-CSRF-Token", g.csrf)
	} else if g.key != "" {
		req.Header.Set("Authorization", "Bearer "+g.key)
	}
	res, err := g.client.Do(req)
	if err != nil {
		g.Fatal(err)
	}
	defer res.Body.Close()
	for _, cookie := range res.Cookies() {
		if cookie.Name == "gw_csrf" {
			g.csrf = cookie.Value
		}
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		g.Fatal(err)
	}
	if res.StatusCode != status {
		g.Fatalf("%s %s returned %d, want %d (%s)", method, path, res.StatusCode, status, logClip(string(body), 300))
	}
	return body
}
func (g *gatewayTest) create(path string, body fields) fields {
	g.Helper()
	var record fields
	if err := json.Unmarshal(g.call("POST", "/admin/api/"+path, body, 201), &record); err != nil {
		g.Fatal(err)
	}
	return record
}
func TestGatewayRoundTrip(t *testing.T) {
	db := gatewayDatabase(t)
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	t.Setenv("COOKIE_SECURE", "false")
	t.Setenv("ADMIN_USERNAME", "admin")
	t.Setenv("MAX_ATTEMPTS", "2")
	password := rand.Text()
	t.Setenv("ADMIN_PASSWORD", password)
	s, err := New(db, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	g := gatewayTest{T: t, url: server.URL, client: server.Client()}
	g.client.Timeout = 10 * time.Second
	g.client.Jar, _ = cookiejar.New(nil)
	g.call("GET", "/v1/models", nil, 401)
	g.call("POST", "/admin/api/login", fields{"username": "admin", "password": password}, 200)
	client := g.create("client-keys", fields{"name": "tester", "dailyRequestLimit": 10})
	g.key = client["key"].(string)
	var failed, succeeded, sockets atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer provider-test" {
			t.Error("provider did not receive its own credentials")
		}
		if websocket.IsWebSocketUpgrade(r) {
			sockets.Add(1)
			u := websocket.Upgrader{}
			socket, err := u.Upgrade(w, r, nil)
			if err != nil {
				t.Error(err)
				return
			}
			defer socket.Close()
			for {
				if _, _, err = socket.ReadMessage(); err != nil {
					return
				}
				err = socket.WriteJSON(fields{"type": "response.completed", "response": fields{"id": "resp_a", "usage": fields{"input_tokens": 4, "output_tokens": 2}}})
				if err != nil {
					return
				}
			}
		}
		if r.URL.Path == "/bad/chat/completions" {
			failed.Add(1)
			http.Error(w, "temporarily down", 503)
			return
		}
		succeeded.Add(1)
		var body fields
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
			return
		}
		if r.URL.Path != "/good/chat/completions" || body["model"] != "upstream" {
			t.Errorf("unexpected target %s, model %v", r.URL.Path, body["model"])
		}
		if body["stream"] == true {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"Hello\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":2,\"completion_tokens\":1}}\n\ndata: [DONE]\n\n")
			return
		}
		writeJSON(w, 200, fields{"model": "upstream", "choices": []fields{{"message": fields{"role": "assistant", "content": "Hello"}, "finish_reason": "stop"}}, "usage": fields{"prompt_tokens": 2, "completion_tokens": 1}})
	}))
	defer upstream.Close()
	var preferred []any
	for _, name := range []string{"bad", "good"} {
		ch := g.create("channels", fields{"name": name, "credential": "provider-test", "enabled": true, "baseUrl": upstream.URL + "/" + name, "protocols": []string{"chat_completions"}, "modelMappings": []fields{{"upstreamModel": "upstream", "canonicalModelId": "alias"}}})
		preferred = append(preferred, ch["id"])
	}
	g.call("PUT", "/admin/api/model-routes", fields{"modelId": "alias", "preferredChannelIds": preferred, "expectedRevision": 0}, 200)
	for _, path := range []string{"/v1/models", "/v1beta/models"} {
		if !bytes.Contains(g.call("GET", path, nil, 200), []byte("alias")) {
			t.Fatalf("alias missing from %s", path)
		}
	}
	msg := []fields{{"role": "user", "content": "hi"}}
	for _, turn := range []struct {
		path string
		body fields
	}{
		{"/v1/chat/completions", fields{"model": "alias", "messages": msg}},
		{"/v1/responses", fields{"model": "alias", "input": "hi"}},
		{"/v1/messages", fields{"model": "alias", "messages": msg, "max_tokens": 20}},
		{"/v1beta/models/alias:generateContent", fields{"contents": []fields{{"role": "user", "parts": []fields{{"text": "hi"}}}}}},
		{"/v1/chat/completions", fields{"model": "alias", "messages": msg, "stream": true}},
		{"/v1/models/alias:streamGenerateContent", fields{"contents": []fields{{"role": "user", "parts": []fields{{"text": "hi"}}}}}},
	} {
		result := g.call("POST", turn.path, turn.body, 200)
		if !bytes.Contains(result, []byte("Hello")) {
			t.Fatalf("%s missing upstream output: %s", turn.path, result)
		}
		if turn.body["stream"] == true && !bytes.HasSuffix(result, []byte("data: [DONE]\n\n")) {
			t.Errorf("truncated SSE: %q", result)
		}
	}
	if failed.Load() != 1 || succeeded.Load() != 6 {
		t.Errorf("upstream counts: %d failed and %d succeeded", failed.Load(), succeeded.Load())
	}
	g.create("channels", fields{"name": "native", "credential": "provider-test", "enabled": true, "baseUrl": upstream.URL, "protocols": []string{"responses"}, "models": []string{"native"}, "requestPassthrough": true, "responsesWebSocket": true})
	socket, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", http.Header{"Authorization": {"Bearer " + g.key}})
	if err != nil {
		t.Fatal(err)
	}
	defer socket.Close()
	socket.SetReadDeadline(time.Now().Add(5 * time.Second))
	event := fields{"type": "response.create", "model": "native", "input": "hi"}
	for range 2 {
		if err = socket.WriteJSON(event); err != nil {
			t.Fatal(err)
		}
		var answer fields
		if err = socket.ReadJSON(&answer); err != nil || answer["type"] != "response.completed" {
			t.Fatalf("WebSocket %v %v", answer, err)
		}
		event["previous_response_id"] = "resp_a"
	}
	if sockets.Load() != 1 {
		t.Fatal("continuation opened another connection")
	}
	for _, path := range []string{"me", "channels", "client-keys", "model-routes", "request-logs", "channel-health", "usage-report", "routing/live", "occupancy", "request-logs/filter-options", "request-log-retention", "model-prices", "model-default-prices", "web-search-settings", "system-prompt-settings", "key-auto-disable-settings", "model-test-settings", "upstream-request-settings", "upstream-model-sync-settings", "egress-proxies", "audit-logs"} {
		g.call("GET", "/admin/api/"+path, nil, 200)
	}
	g.call("POST", "/admin/api/client-keys/"+client["id"].(string)+"/revoke", nil, 200)
	if err = socket.WriteJSON(event); err != nil {
		t.Fatal(err)
	}
	if _, msg, err := socket.ReadMessage(); err != nil || !bytes.Contains(msg, []byte("invalid_api_key")) {
		t.Errorf("revoked connection: %q %v", msg, err)
	}
	var count, tokens int
	if err = db.QueryRow("select count(*),sum(total_tokens) from request_logs where status_code=200").Scan(&count, &tokens); err != nil || count != 8 || tokens != 30 {
		t.Fatalf("logs: %d, tokens: %d, err: %v", count, tokens, err)
	}
	if err = db.QueryRow("select requests,tokens from client_key_quota_usage where client_key_id=$1", client["id"]).Scan(&count, &tokens); err != nil || count != 8 || tokens != 30 {
		t.Fatalf("usage: %d, tokens: %d, err: %v", count, tokens, err)
	}
}
