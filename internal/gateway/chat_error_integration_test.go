package gateway

import (
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestChatErrorEnvelopeFallback(t *testing.T) {
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	t.Setenv("COOKIE_SECURE", "false")
	t.Setenv("ADMIN_USERNAME", "admin")
	password := rand.Text()
	t.Setenv("ADMIN_PASSWORD", password)
	t.Setenv("MAX_ATTEMPTS", "2")
	db := testdb.Open(t)
	s, err := newServer(t.Context(), db, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	defer s.transport.CloseIdleConnections()
	if err := s.admin.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	g := gatewayTest{T: t, url: server.URL, client: server.Client()}
	g.client.Jar, _ = cookiejar.New(nil)
	g.call("POST", "/admin/api/login", fields{"username": "admin", "password": password}, 200)
	g.key = g.create("client-keys", fields{"name": "chat stream"})["key"].(string)

	const problem = "{\"error\":{\"message\":\"upstream down\",\"code\":\"upstream_down\"},\"metadata\":\"rule input only\"}"
	const usage = "\"usage\":{\"prompt_tokens\":7,\"completion_tokens\":2,\"total_tokens\":9}"
	const tail = "data: {" + usage + "}\n\ndata: [DONE]\n\n"
	const nativeError = ": heartbeat\n\ndata: " + problem + "\n\n" + tail
	const afterDone = "data: {\"usage\":{\"completion_tokens\":51,\"total_tokens\":58}}\n\n"
	const rawJSON = "{\"error\":{\"message\":\"upstream down\",\"code\":\"upstream_down\"},\"metadata\":\"rule input only\"," + usage + "}"
	var backupCalls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok/chat/completions":
			backupCalls.Add(1)
			io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"backup works\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
		case "/error/chat/completions":
			io.WriteString(w, nativeError+afterDone)
		case "/json/chat/completions":
			io.WriteString(w, rawJSON)
		case "/partial/chat/completions":
			io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"first text\"}}]}\n\n"+nativeError+afterDone)
		case "/rate/chat/completions":
			w.Header().Set("Retry-After", "0")
			w.WriteHeader(http.StatusTooManyRequests)
			io.WriteString(w, "{\"error\":{\"code\":\"rate_limit_exceeded\",\"retry_after_seconds\":9}}")
		default:
			t.Errorf("unexpected upstream path: %s", r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer upstream.Close()
	channel := func(alias, path string) string {
		t.Helper()
		return g.create("channels", fields{"name": alias + path, "credential": "provider-test", "baseUrl": upstream.URL + "/" + path,
			"protocols": []string{"chat_completions"}, "modelMappings": []fields{{"upstreamModel": "upstream", "canonicalModelId": alias}}})["id"].(string)
	}
	prefer := func(alias string, ids ...string) {
		t.Helper()
		g.call("PUT", "/admin/api/model-routes", fields{"modelId": alias, "preferredChannelIds": ids, "expectedRevision": 0}, 200)
	}
	quotaBlock := func(id string) {
		t.Helper()
		_, err := db.ExecContext(t.Context(), "insert into channel_key_rate_limits (key_id,enabled,daily_request_limit,updated_at) select id,true,0,0 from channel_keys where channel_id=$1", id)
		if err != nil {
			t.Fatal(err)
		}
	}
	setAction := func(id, action string) {
		t.Helper()
		g.call("PUT", "/admin/api/channels/"+id+"/key-disable-policy", fields{"override": fields{"enabled": true, "rules": []fields{{
			"id": "first_frame", "name": "First frame", "statusCodes": []int{200}, "bodyPatterns": []string{"rule input only"},
			"windowMinutes": 5, "threshold": 1, "action": "NONE", "requestAction": action, "matchLogic": "AND",
		}}}}, 200)
	}
	type observation struct {
		body, code, diagnostic string
		header                 http.Header
		attempts               []requestlog.Attempt
	}
	call := func(alias, path string, stream bool, wantStatus int) observation {
		t.Helper()
		payload, _ := json.Marshal(fields{"model": alias, "stream": stream, "max_tokens": 32, "messages": []fields{{"role": "user", "content": "hi"}}})
		req, err := http.NewRequestWithContext(t.Context(), "POST", server.URL+path, strings.NewReader(string(payload)))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+g.key)
		req.Header.Set("Content-Type", "application/json")
		res, err := g.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != wantStatus {
			t.Fatalf("%s: %d %s (%v), want %d", alias, res.StatusCode, body, err, wantStatus)
		}
		got := observation{body: string(body), header: res.Header}
		var attempts []byte
		err = db.QueryRowContext(t.Context(), "select coalesce(error_code,''), coalesce(upstream_error_body,''), attempts_json from request_logs where request_id=$1", res.Header.Get("X-Request-Id")).Scan(&got.code, &got.diagnostic, &attempts)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(attempts, &got.attempts); err != nil {
			t.Fatal(err)
		}
		return got
	}
	checkFailureUsage := func(got observation) {
		t.Helper()
		if len(got.attempts) == 0 || got.attempts[0].Billing == nil || got.attempts[0].Billing.TotalTokens == nil || *got.attempts[0].Billing.TotalTokens != 9 {
			t.Fatalf("first attempt lost upstream usage: %+v", got.attempts)
		}
	}
	for _, tc := range []struct {
		alias, endpoint, body string
		stream                bool
	}{
		{"replay-json", "json", rawJSON, false},
		{"replay-sse", "error", ": connected\n" + nativeError, true},
	} {
		t.Run(tc.alias, func(t *testing.T) {
			primary, backup := channel(tc.alias, tc.endpoint), channel(tc.alias, "ok")
			quotaBlock(backup)
			prefer(tc.alias, primary, backup)
			got := call(tc.alias, "/v1/chat/completions", tc.stream, 200)
			checkFailureUsage(got)
			if got.body != tc.body || got.code != "chat_failed" || strings.Contains(got.diagnostic, "rule input only") || !strings.Contains(got.diagnostic, "upstream_down") {
				t.Fatalf("unexpected replay: %+v", got)
			}
			if len(got.attempts) != 2 || got.attempts[0].StatusCode != 200 || got.attempts[0].UpstreamErrorStatusCode != 500 || !got.attempts[0].Committed || got.attempts[0].Retryable || !got.attempts[1].Skipped || backupCalls.Load() != 0 {
				t.Fatalf("unexpected replay attempt sequence: %+v", got.attempts)
			}
		})
	}

	prefer("switch", channel("switch", "error"), channel("switch", "ok"))
	got := call("switch", "/v1/chat/completions", true, 200)
	checkFailureUsage(got)
	if !strings.Contains(got.body, "backup works") || strings.Contains(got.body, "upstream down") || len(got.attempts) != 2 || got.attempts[0].Committed || backupCalls.Load() != 1 {
		t.Fatalf("unexpected fallback: %+v", got)
	}

	fast := channel("fast", "error")
	setAction(fast, "FAIL_FAST")
	prefer("fast", fast, channel("fast", "ok"))
	got = call("fast", "/v1/chat/completions", true, 200)
	checkFailureUsage(got)
	if strings.TrimPrefix(got.body, ": connected\n") != nativeError || len(got.attempts) != 1 || got.code != "chat_failed" || backupCalls.Load() != 1 {
		t.Fatalf("unexpected fail-fast outcome: %+v", got)
	}

	forced := channel("forced", "error")
	setAction(forced, "FAILOVER")
	got = call("forced", "/v1/chat/completions", true, 502)
	checkFailureUsage(got)
	if got.code != "upstream_error" || strings.Contains(got.body, "upstream down") || got.attempts[0].Committed {
		t.Fatalf("forced failover replayed the upstream envelope: %+v", got)
	}

	for _, path := range []string{"error", "partial"} {
		alias := "convert-" + path
		channel(alias, path)
		got = call(alias, "/v1/messages", true, 200)
		checkFailureUsage(got)
		if got.code != "chat_failed" || strings.Count(got.body, "event: error") != 1 || !strings.Contains(got.body, "upstream down") || strings.Contains(got.body, "[DONE]") || strings.Contains(got.body, "first text") != (path == "partial") {
			t.Fatalf("unexpected converted failure: %+v", got)
		}
	}

	prefer("superseded", channel("superseded", "error"), channel("superseded", "rate"))
	got = call("superseded", "/v1/chat/completions", true, 429)
	checkFailureUsage(got)
	if got.header.Get("Retry-After") != "1" || strings.Contains(got.body, "upstream down") || len(got.attempts) != 2 {
		t.Fatalf("later upstream failure did not supersede the replay: %+v", got)
	}
}
