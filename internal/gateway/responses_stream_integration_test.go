package gateway

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
	"github.com/gorilla/websocket"
)

func TestResponsesStreamRateLimitCommitBoundary(t *testing.T) {
	db := testdb.Open(t)
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	t.Setenv("COOKIE_SECURE", "false")
	t.Setenv("ADMIN_USERNAME", "admin")
	password := rand.Text()
	t.Setenv("ADMIN_PASSWORD", password)
	t.Setenv("MAX_ATTEMPTS", "2")
	s, err := newServer(t.Context(), db, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.transport.CloseIdleConnections)
	cooldownCtx, cancelCooldown := context.WithCancel(t.Context())
	cooldownDone := make(chan struct{})
	go func() {
		defer close(cooldownDone)
		s.routing.RunCooldownWrites(cooldownCtx)
	}()
	t.Cleanup(func() {
		cancelCooldown()
		<-cooldownDone
	})
	if err := s.admin.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	g := gatewayTest{T: t, url: server.URL, client: server.Client()}
	g.client.Timeout = 5 * time.Second
	g.client.Jar, _ = cookiejar.New(nil)
	g.call("POST", "/admin/api/login", fields{"username": "admin", "password": password}, 200)
	g.key = g.create("client-keys", fields{"name": "responses stream"})["key"].(string)

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		if r.URL.Path != "/committed/responses" {
			w.Header().Set("Retry-After", "7")
		}
		switch r.URL.Path {
		case "/ok/responses":
			io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_ok\",\"status\":\"completed\"}}\n\n")
		case "/limited/responses", "/committed/responses":
			io.WriteString(w, ": heartbeat\n\ndata: {\"type\":\"response.created\",\"response\":{\"id\":\"resp_limited\"}}\n\n")
			if r.URL.Path == "/committed/responses" {
				io.WriteString(w, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"started\"}\n\n")
			}
			io.WriteString(w, "data: {\"type\":\"response.failed\",\"response\":{\"id\":\"resp_limited\",\"error\":{\"type\":\"rate_limit_error\",\"message\":\"slow down\",\"retry_after_ms\":1500},\"output\":[{\"text\":\"diagnostic exclusion\"}]}}\n\n")
		case "/incomplete-event/responses":
			fmt.Fprint(w, "data: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n")
		case "/incomplete-completion/responses":
			fmt.Fprint(w, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"incomplete\",\"incomplete_details\":{\"reason\":\"max_output_tokens\"}}}\n\n")
		case "/rule/responses":
			io.WriteString(w, "data: {\"type\":\"response.failed\",\"response\":{\"id\":\"resp_rule\",\"error\":{\"code\":\"server_error\"},\"extra\":\"retry by policy\",\"output\":[{\"text\":\"generated rule exclusion\"}]}}\n\n")
		case "/raw/responses":
			if r.URL.RawQuery != "x=%2F&&x=last&flag" || r.Header.Get("X-Trace-Inbound") != "" {
				t.Errorf("raw passthrough query or headers changed: %s", r.URL.RawQuery)
			}
			io.WriteString(w, "data: {\"type\":\"response.completed\",\"response\":{\"id\":\"resp_raw\",\"status\":\"completed\"}}\n\n")
		default:
			t.Errorf("unexpected upstream path %q", r.URL.Path)
		}
	}))
	defer upstream.Close()
	channel := func(alias, path string) string {
		t.Helper()
		return g.create("channels", fields{"name": alias + path, "credential": "provider-test", "baseUrl": upstream.URL + "/" + path,
			"protocols": []string{"responses"}, "modelMappings": []fields{{"upstreamModel": "upstream", "canonicalModelId": alias}}})["id"].(string)
	}
	prefer := func(alias string, first, second string) {
		t.Helper()
		g.call("PUT", "/admin/api/model-routes", fields{"modelId": alias, "preferredChannelIds": []string{first, second}, "expectedRevision": 0}, 200)
	}
	request := func(alias string, status int, code string) (string, http.Header) {
		t.Helper()
		body := fmt.Sprintf("{\"model\":%q,\"input\":\"hi\",\"stream\":true}", alias)
		endpoint := server.URL + "/v1/responses"
		if alias == "raw" {
			endpoint += "?x=%2F&&key=private&x=last&flag"
		}
		req, err := http.NewRequestWithContext(t.Context(), "POST", endpoint, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+g.key)
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-Trace-Inbound", "local only")
		res, err := g.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		data, err := io.ReadAll(res.Body)
		if err != nil || res.StatusCode != status || res.Header.Get("X-Prism-Error-Code") != code {
			t.Fatalf("%s returned %d %s (%v)", alias, res.StatusCode, data, err)
		}
		return string(data), res.Header
	}
	attempts := func(headers http.Header) ([]requestlog.Attempt, string) {
		t.Helper()
		var data []byte
		var diagnostic string
		err := db.QueryRowContext(t.Context(), "select attempts_json, coalesce(upstream_error_body, '') from request_logs where request_id=$1", headers.Get("X-Request-Id")).Scan(&data, &diagnostic)
		if err != nil {
			t.Fatal(err)
		}
		var result []requestlog.Attempt
		if err := json.Unmarshal(data, &result); err != nil {
			t.Fatal(err)
		}
		return result, diagnostic
	}
	prefer("fallback", channel("fallback", "limited"), channel("fallback", "ok"))
	body, headers := request("fallback", 200, "")
	if !strings.Contains(body, "resp_ok") || strings.Contains(body, "resp_limited") || strings.Contains(body, "heartbeat") {
		t.Fatalf("precommit output escaped fallback: %s", body)
	}
	logged, _ := attempts(headers)
	if len(logged) != 2 || logged[0].StatusCode != 200 || logged[0].UpstreamErrorStatusCode != 429 || logged[0].Committed || logged[0].FirstTokenMs != 0 || !logged[1].Committed {
		t.Fatalf("unexpected fallback attempts: %+v", logged)
	}
	channel("single", "limited")
	_, headers = request("single", 429, "upstream_error")
	if headers.Get("Retry-After") != "7" {
		t.Errorf("Retry-After = %q", headers.Get("Retry-After"))
	}
	prefer("committed", channel("committed", "committed"), channel("committed", "ok"))
	body, headers = request("committed", 200, "")
	if !strings.Contains(body, "started") || !strings.Contains(body, "response.failed") || strings.Contains(body, "resp_ok") {
		t.Fatalf("committed output = %s", body)
	}
	logged, diagnostic := attempts(headers)
	if len(logged) != 1 || !logged[0].Committed || logged[0].UpstreamErrorStatusCode != 429 || logged[0].ErrorCode != "responses_failed" || logged[0].FirstTokenMs == 0 {
		t.Fatalf("unexpected committed attempt: %+v", logged)
	}
	if !strings.Contains(diagnostic, "slow down") || strings.Contains(diagnostic, "diagnostic exclusion") {
		t.Fatalf("unexpected stored diagnostic: %s", diagnostic)
	}
	waitResponsesCooldown(t, db, logged[0], 1500)

	policy := func(id, action, pattern string) {
		t.Helper()
		g.call("PUT", "/admin/api/channels/"+id+"/key-disable-policy", fields{"override": fields{"enabled": true, "rules": []fields{{
			"id": "first_frame", "name": "First frame", "statusCodes": []int{200}, "bodyPatterns": []string{pattern},
			"windowMinutes": 5, "threshold": 1, "action": "NONE", "requestAction": action, "matchLogic": "AND",
		}}}}, 200)
	}
	rule := channel("rule", "rule")
	policy(rule, "FAILOVER", "retry by policy")
	prefer("rule", rule, channel("rule", "ok"))
	body, headers = request("rule", 200, "")
	logged, _ = attempts(headers)
	if len(logged) != 2 || !logged[0].Retryable || logged[0].Committed || !strings.Contains(body, "resp_ok") || strings.Contains(body, "resp_rule") {
		t.Fatalf("matching first-frame rule did not fail over: %s, %+v", body, logged)
	}
	details := logged[1].Forwarding
	if logged[1].ForwardingMode != "standard" || logged[1].ModelRewritten == nil || !*logged[1].ModelRewritten || details == nil || details.Transport != "sse" || details.BodyHandling != "serialized" || details.QueryHandling != "managed" {
		t.Fatalf("unexpected mapped forwarding details: %+v, %+v", logged[1], details)
	}
	excluded := channel("excluded", "rule")
	policy(excluded, "FAILOVER", "generated rule exclusion")
	prefer("excluded", excluded, channel("excluded", "ok"))
	body, headers = request("excluded", 200, "")
	logged, diagnostic = attempts(headers)
	if len(logged) != 1 || !logged[0].Committed || !strings.Contains(body, "generated rule exclusion") || strings.Contains(diagnostic, "generated rule exclusion") {
		t.Fatalf("generated output affected the outcome: %s, %s, %+v", body, diagnostic, logged)
	}
	fast := channel("fast", "limited")
	policy(fast, "FAIL_FAST", "slow down")
	prefer("fast", fast, channel("fast", "ok"))
	_, headers = request("fast", 429, "upstream_error")
	logged, _ = attempts(headers)
	if len(logged) != 1 || logged[0].Retryable || logged[0].Committed || headers.Get("Retry-After") != "7" {
		t.Fatalf("unexpected fail-fast response: %v, %+v", headers, logged)
	}
	waitResponsesCooldown(t, db, logged[0], 7000)
	g.create("channels", fields{"name": "raw", "credential": "provider-test", "baseUrl": upstream.URL + "/raw",
		"protocols": []string{"responses"}, "models": []string{"raw"}, "requestPassthrough": true})
	_, headers = request("raw", 200, "")
	logged, _ = attempts(headers)
	if len(logged) != 1 {
		t.Fatalf("unexpected passthrough attempts: %+v", logged)
	}
	details = logged[0].Forwarding
	if logged[0].ForwardingMode != "passthrough" || logged[0].ModelRewritten == nil || *logged[0].ModelRewritten || details == nil || details.Transport != "sse" || details.BodyHandling != "original" || details.QueryHandling != "filtered" || details.ForwardedHeaders == nil || *details.ForwardedHeaders == 0 || details.FilteredHeaders == nil || *details.FilteredHeaders == 0 {
		t.Fatalf("unexpected raw forwarding details: %+v, %+v", logged[0], details)
	}
	for _, tc := range []struct {
		model string
		cool  bool
	}{{"incomplete-event", true}, {"incomplete-completion", false}} {
		id := channel(tc.model, tc.model)
		_, headers = request(tc.model, 200, "")
		logged, _ = attempts(headers)
		if len(logged) != 1 || logged[0].ErrorCode != "responses_incomplete" || !logged[0].OutputLimitReached {
			t.Fatalf("%s: unexpected logged outcome: %+v", tc.model, logged)
		}
		_, cooled := s.routing.Cooldowns()["ch:"+id]
		if cooled != tc.cool {
			t.Fatalf("%s: channel cooling = %t, want %t", tc.model, cooled, tc.cool)
		}
	}
	t.Setenv("SSE_PREFIX_LIMIT_BYTES", "32")
	channel("prefix", "limited")
	request("prefix", 502, "upstream_prefix_too_large")
}

func waitResponsesCooldown(t *testing.T, db *sql.DB, attempt requestlog.Attempt, expectedMS int64) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()
	ticker := time.NewTicker(10 * time.Millisecond)
	defer ticker.Stop()
	key := "kc:" + attempt.ChannelID + ":" + attempt.ChannelKeyID + ":" + attempt.UpstreamModel
	for {
		var reason string
		var delayMS int64
		err := db.QueryRowContext(ctx, "select reason, cooldown_until-updated_at from cooldown_state where state_key=$1", key).Scan(&reason, &delayMS)
		if err == nil {
			if reason != "rate_limited" || delayMS != expectedMS {
				t.Fatalf("cooldown %s = %q %dms, want rate_limited %dms", key, reason, delayMS, expectedMS)
			}
			return
		}
		if !errors.Is(err, sql.ErrNoRows) {
			t.Fatalf("reading cooldown %s: %v", key, err)
		}
		select {
		case <-ctx.Done():
			t.Fatalf("waiting for cooldown %s: %v", key, ctx.Err())
		case <-ticker.C:
		}
	}
}

func TestResponsesWebSocketContinuesAfterTerminalEvents(t *testing.T) {
	db := testdb.Open(t)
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
	if err := s.admin.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	g := gatewayTest{T: t, url: server.URL, client: server.Client()}
	g.client.Timeout = 5 * time.Second
	g.client.Jar, _ = cookiejar.New(nil)
	g.call("POST", "/admin/api/login", fields{"username": "admin", "password": password}, 200)
	g.key = g.create("client-keys", fields{"name": "responses socket", "dailyRequestLimit": 10})["key"].(string)
	terminal := []string{"failed", "incomplete", "cancelled", "completed"}
	release := make(chan struct{}, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		for i, status := range terminal {
			if _, _, err := conn.ReadMessage(); err != nil {
				t.Error(err)
				return
			}
			response := fields{"id": fmt.Sprintf("resp_%d", i), "status": "in_progress"}
			created := fields{"type": "response.created", "response": response}
			if i == 0 {
				created["usage"] = fields{"input_tokens": 8, "total_tokens": 0, "input_tokens_details": fields{"cached_tokens": 2}}
			}
			if err := conn.WriteJSON(created); err != nil {
				t.Error(err)
				return
			}
			if i == 0 {
				select {
				case <-release:
				case <-time.After(5 * time.Second):
					return
				}
			}
			response["status"] = status
			if i == 0 {
				response["usage"] = fields{"output_tokens": 5, "input_tokens_details": fields{"cache_write_tokens": 3}}
			}
			if err := conn.WriteJSON(fields{"type": "response." + status, "response": response}); err != nil {
				t.Error(err)
				return
			}
			if i == 0 {
				if err := conn.WriteJSON(fields{"type": "rate_limits.updated"}); err != nil {
					t.Error(err)
					return
				}
			}
		}
		conn.ReadMessage()
	}))
	defer upstream.Close()
	channelID := g.create("channels", fields{"name": "native", "credential": "provider-test", "baseUrl": upstream.URL,
		"protocols": []string{"responses"}, "models": []string{"native"}, "requestPassthrough": true, "responsesWebSocket": true})["id"].(string)
	_, err = db.ExecContext(t.Context(), `insert into channel_key_rate_limits (key_id, enabled, daily_request_limit, updated_at)
		select id, true, 10, 0 from channel_keys where channel_id=$1`, channelID)
	if err != nil {
		t.Fatal(err)
	}
	dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
	conn, _, err := dialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", http.Header{"Authorization": {"Bearer " + g.key}})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	read := func(expected string) {
		t.Helper()
		var event fields
		if err := conn.ReadJSON(&event); err != nil || event["type"] != expected {
			t.Fatalf("received %v (%v), want %s", event, err, expected)
		}
	}
	metrics := func() string {
		w := httptest.NewRecorder()
		s.telemetry.Handler().ServeHTTP(w, httptest.NewRequest("GET", "/metrics", nil))
		return w.Body.String()
	}
	for i, status := range terminal {
		if err := conn.WriteJSON(fields{"type": "response.create", "model": "native", "input": "hi"}); err != nil {
			t.Fatal(err)
		}
		read("response.created")
		if i == 0 {
			if strings.Contains(metrics(), "gateway_ttft_seconds_count") {
				t.Error("response.created recorded TTFT")
			}
			release <- struct{}{}
		}
		read("response." + status)
		if i == 0 {
			read("rate_limits.updated")
		}
	}
	var raw []byte
	var input, output, cached, cachedWrite, total int64
	var reasoning sql.NullInt64
	err = db.QueryRowContext(t.Context(), `select input_tokens, output_tokens, cached_tokens, cached_write_tokens,
		reasoning_tokens, total_tokens, attempts_json from request_logs where alias = 'native' and usage_known`).
		Scan(&input, &output, &cached, &cachedWrite, &reasoning, &total, &raw)
	if err != nil {
		t.Fatal(err)
	}
	if input != 8 || output != 5 || cached != 2 || cachedWrite != 3 || total != 0 || reasoning.Valid {
		t.Fatalf("request usage: input=%d output=%d cached=%d written=%d total=%d reasoning=%+v", input, output, cached, cachedWrite, total, reasoning)
	}
	var attempts []requestlog.Attempt
	if err := json.Unmarshal(raw, &attempts); err != nil {
		t.Fatal(err)
	}
	if len(attempts) != 1 || attempts[0].Billing == nil || attempts[0].Billing.TotalTokens == nil || *attempts[0].Billing.TotalTokens != 0 {
		t.Fatalf("attempts did not preserve explicit zero usage: %s", raw)
	}
	var callerTokens, upstreamTokens int64
	err = db.QueryRowContext(t.Context(), `select
		coalesce((select sum(tokens) from client_key_quota_usage), 0),
		coalesce((select sum(tokens) from channel_key_daily_usage), 0)`).Scan(&callerTokens, &upstreamTokens)
	if err != nil || callerTokens != 0 || upstreamTokens != 0 {
		t.Fatalf("quota usage: caller=%d upstream=%d err=%v", callerTokens, upstreamTokens, err)
	}
	deadline, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		var count int
		if err := db.QueryRowContext(deadline, "select count(*) from request_logs where alias='native'").Scan(&count); err != nil {
			t.Fatal(err)
		}
		if count == len(terminal) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !strings.Contains(metrics(), "gateway_ttft_seconds_count{alias=\"native\",channel=\"native\"} 4") {
		t.Error("TTFT did not count all four terminal events")
	}
}
