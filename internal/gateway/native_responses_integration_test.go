package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestNativeResponsesCodexHeadersAndTools(t *testing.T) {
	db := testdb.Open(t)
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	t.Setenv("COOKIE_SECURE", "false")
	t.Setenv("ADMIN_USERNAME", "admin")
	t.Setenv("ADMIN_PASSWORD", "native-responses-test-password")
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
	g.client.Jar, _ = cookiejar.New(nil)
	g.call("POST", "/admin/api/login", fields{"username": "admin", "password": "native-responses-test-password"}, 200)
	g.key = g.create("client-keys", fields{"name": "native responses"})["key"].(string)

	var calls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != "/responses" {
			t.Errorf("upstream path = %q", r.URL.Path)
		}
		for name, want := range map[string]string{
			"Authorization": "Bearer upstream-test", "User-Agent": "codex-tui/1.2.3 test",
			"Originator": "codex-tui", "Version": "", "X-Codex-Window-Id": "$" + "{sessionId}",
			"OpenAI-Beta": "responses_multi_agent=v1", "X-Codex-Parent-Thread-Id": "", "X-Codex-Exclude": "",
		} {
			if got := r.Header.Get(name); got != want {
				t.Errorf("upstream %s = %q, want %q", name, got, want)
			}
		}
		var body struct {
			Model string
			Tools []json.RawMessage
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		} else if body.Model != "upstream-model" || len(body.Tools) != 2 || !bytes.Contains(body.Tools[0], []byte("web_search")) || bytes.Contains(body.Tools[1], []byte("required")) {
			t.Errorf("upstream body did not preserve native tools: %+v", body)
		}
		httpapi.JSON(w, 200, fields{"id": "resp_native", "object": "response", "status": "completed", "model": "upstream-model", "output": []any{}})
	}))
	defer upstream.Close()
	for alias, protocol := range map[string]string{"native": "responses", "converted": "chat_completions"} {
		g.create("channels", fields{"name": alias, "credential": "upstream-test", "baseUrl": upstream.URL,
			"protocols": []string{protocol}, "modelMappings": []fields{{"upstreamModel": "upstream-model", "canonicalModelId": alias}}})
	}
	tools := []fields{{"type": "web_search"}, {"type": "function", "name": "lookup", "parameters": fields{"type": "object"}}}
	data, err := json.Marshal(fields{"model": "native", "input": "hello", "tools": tools})
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, server.URL+"/v1/responses", bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Authorization", "Bearer "+g.key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "codex-tui/1.2.3 test")
	req.Header.Set("Originator", "codex-tui")
	req.Header.Set("X-Codex-Window-Id", "$"+"{sessionId}")
	req.Header.Set("X-Codex-Parent-Thread-Id", "hop-by-hop")
	req.Header.Set("Connection", "x-codex-parent-thread-id")
	req.Header.Add("X-Codex-Exclude", "duplicate-one")
	req.Header.Add("X-Codex-Exclude", "duplicate-two")
	req.Header.Set("OpenAI-Beta", "unrelated=v1, responses_multi_agent=v1")
	res, err := g.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	if err != nil || res.StatusCode != http.StatusOK || !bytes.Contains(body, []byte("resp_native")) {
		t.Fatalf("native response = %d %s (%v)", res.StatusCode, body, err)
	}
	converted := g.call("POST", "/v1/responses", fields{"model": "converted", "input": "hello", "tools": tools}, 400)
	if !strings.Contains(string(converted), "protocol_conversion_unsupported") || calls.Load() != 1 {
		t.Fatalf("cross-protocol search = %s, upstream calls = %d", converted, calls.Load())
	}
}
