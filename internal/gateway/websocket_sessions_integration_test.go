package gateway

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
	"github.com/gorilla/websocket"
)

func TestResponsesWebSocketSessionLimitsAndRoutePreview(t *testing.T) {
	db := testdb.Open(t)
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	t.Setenv("COOKIE_SECURE", "false")
	t.Setenv("ADMIN_USERNAME", "admin")
	password := rand.Text()
	t.Setenv("ADMIN_PASSWORD", password)
	t.Setenv("RESPONSES_WS_MAX_CONNECTIONS", "2")
	t.Setenv("RESPONSES_WS_MAX_CONNECTIONS_PER_KEY", "2")
	shutdown, stop := context.WithCancel(t.Context())
	defer stop()
	s, err := newServer(shutdown, db, make([]byte, 32))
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
	const connections = "/admin/api/responses-connections"
	g.call("GET", connections, nil, http.StatusUnauthorized)
	g.call("POST", "/admin/api/login", fields{"username": "admin", "password": password}, http.StatusOK)
	caller := g.create("client-keys", fields{"name": "caller", "maxConcurrentRequests": 1, "dailyRequestLimit": 10})
	other := g.create("client-keys", fields{"name": "second caller"})
	third := g.create("client-keys", fields{"name": "third caller"})
	paused := g.create("client-keys", fields{"name": "paused caller", "requestsPerMinute": 0})

	var upstreamCalls atomic.Int32
	created := make(chan struct{}, 1)
	complete := make(chan struct{})
	defer close(complete)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		upgrader := websocket.Upgrader{}
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		var body fields
		if err := conn.ReadJSON(&body); err != nil {
			t.Error(err)
			return
		}
		if body["input"] == "hold" {
			created <- struct{}{}
			select {
			case <-complete:
			case <-t.Context().Done():
				return
			}
		}
		_ = conn.WriteJSON(fields{"type": "response.completed", "response": fields{"id": "resp_session", "status": "completed", "model": "native", "output": []any{}}})
		_, _, _ = conn.ReadMessage()
	}))
	defer upstream.Close()
	for name, websocket := range map[string]bool{"sockets": true, "http": false} {
		g.create("channels", fields{"name": name, "credential": "upstream-test", "enabled": true, "baseUrl": upstream.URL,
			"protocols": []string{"responses"}, "models": []string{"native"}, "requestPassthrough": true, "responsesWebSocket": websocket})
	}

	preview := func(record fields, transport string, want int, reason string) routePreviewResponse {
		t.Helper()
		endpoint := "/admin/api/client-keys/" + record["id"].(string) + "/route-preview?"
		query := url.Values{"model": {"native"}, "protocol": {"responses"}, "transport": {transport}}
		var result routePreviewResponse
		if err := json.Unmarshal(g.call("GET", endpoint+query.Encode(), nil, http.StatusOK), &result); err != nil {
			t.Fatal(err)
		}
		gotReason := ""
		if result.Reason != nil {
			gotReason = *result.Reason
		}
		if result.Model != "native" || len(result.Candidates) != want || gotReason != reason {
			t.Fatalf("%s preview result %+v, reason %q, want %d candidates with reason %q", transport, result, gotReason, want, reason)
		}
		return result
	}
	g.call("GET", "/admin/api/client-keys/"+caller["id"].(string)+"/route-preview?model=native&protocol=messages&transport=websocket", nil, http.StatusBadRequest)
	preview(caller, "http", 2, "")
	preview(caller, "sse", 2, "")
	preview(paused, "http", 0, "调用方每分钟请求数已满")
	g.key = paused["key"].(string)
	limited := g.call("POST", "/v1/responses", fields{"model": "native", "input": "hi"}, http.StatusTooManyRequests)
	g.key = ""
	if !bytes.Contains(limited, []byte("rate_limit_exceeded")) {
		t.Fatalf("zero RPM returned %s", limited)
	}
	wsPreview := preview(caller, "websocket", 1, "")
	if !strings.HasPrefix(wsPreview.Candidates[0], "sockets · ") || len(wsPreview.Excluded) != 1 || !strings.Contains(wsPreview.Excluded[0], "未启用原生 Responses WebSocket") {
		t.Fatalf("unexpected WebSocket routes: %+v", wsPreview)
	}
	var rows int
	if err := db.QueryRowContext(t.Context(), "select count(*) from client_key_quota_usage where client_key_id=$1", caller["id"]).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("preview reserved %d requests (%v)", rows, err)
	}
	if upstreamCalls.Load() != 0 {
		t.Fatalf("preview sent %d upstream requests", upstreamCalls.Load())
	}

	dial := func(record fields, status int, code string) *websocket.Conn {
		t.Helper()
		dialer := websocket.Dialer{HandshakeTimeout: 5 * time.Second}
		conn, res, err := dialer.Dial("ws"+strings.TrimPrefix(server.URL, "http")+"/v1/responses", http.Header{"Authorization": {"Bearer " + record["key"].(string)}})
		if status == http.StatusSwitchingProtocols {
			if err != nil {
				t.Fatalf("upgrade failed: %v", err)
			}
			t.Cleanup(func() { conn.Close() })
			conn.SetReadDeadline(time.Now().Add(5 * time.Second))
			return conn
		}
		if conn != nil {
			conn.Close()
		}
		if res == nil || err == nil || res.StatusCode != status || res.Header.Get("X-Prism-Error-Code") != code {
			t.Fatalf("upgrade should fail with %d %s: %v (%v)", status, code, res, err)
		}
		res.Body.Close()
		return nil
	}
	firstConn := dial(caller, http.StatusSwitchingProtocols, "")
	preview(caller, "websocket", 0, "调用方 WebSocket 连接已满")
	dial(caller, http.StatusTooManyRequests, "key_websocket_limit_exceeded")
	secondConn := dial(other, http.StatusSwitchingProtocols, "")
	dial(third, http.StatusServiceUnavailable, "websocket_capacity_exceeded")
	preview(caller, "websocket", 0, "实例 WebSocket 连接已满")
	preview(caller, "http", 2, "")

	snapshot := func() socketSessionsView {
		t.Helper()
		var got socketSessionsView
		if err := json.Unmarshal(g.call("GET", connections, nil, http.StatusOK), &got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	listed := snapshot()
	if listed.Limit != 2 || listed.PerKeyLimit != 2 || len(listed.Sessions) != 2 || listed.Sessions[0].ClientKeyID != caller["id"] || listed.Sessions[0].Channel != nil {
		t.Fatalf("unexpected connections: %+v", listed)
	}
	if err := firstConn.WriteJSON(fields{"type": "response.create", "model": "native", "input": "hold"}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-created:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream did not receive a WebSocket turn")
	}
	active := snapshot().Sessions[0]
	if !active.Active || active.Channel == nil || *active.Channel != "sockets" || active.Turns != 0 {
		t.Fatalf("invalid active connection: %+v", active)
	}
	metrics := g.call("GET", "/metrics", nil, http.StatusOK)
	for _, line := range []string{
		"gateway_responses_ws_connections 2", "gateway_responses_ws_active 1", "gateway_responses_ws_limit 2",
		"gateway_responses_ws_rejections_total{reason=\"key\"} 1", "gateway_responses_ws_rejections_total{reason=\"instance\"} 1",
	} {
		if !bytes.Contains(metrics, []byte(line)) {
			t.Errorf("missing WebSocket metric %s", line)
		}
	}
	oldCSRF := g.csrf
	g.csrf = ""
	g.call("DELETE", connections+"/"+active.ID, nil, http.StatusForbidden)
	g.csrf = oldCSRF
	g.call("DELETE", connections+"/"+active.ID, nil, http.StatusNoContent)
	if _, _, err := firstConn.ReadMessage(); err == nil {
		t.Fatal("connection remained open after an administrator disconnected it")
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(snapshot().Sessions) == 2 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond * 10)
	}
	g.call("DELETE", connections+"/"+active.ID, nil, http.StatusNotFound)
	var auditCount int
	if err := db.QueryRowContext(t.Context(), "select count(*) from admin_audit_logs where action='websocket.disconnect' and path=$1 and result='success'", connections+"/"+active.ID).Scan(&auditCount); err != nil || auditCount != 1 {
		t.Fatalf("WebSocket disconnect recorded %d audit entries: %v", auditCount, err)
	}
	preview(caller, "websocket", 1, "")
	thirdConn := dial(third, http.StatusSwitchingProtocols, "")
	if err := thirdConn.WriteJSON(fields{"type": "response.create", "model": "native", "input": "complete"}); err != nil {
		t.Fatal(err)
	}
	var response fields
	if err := thirdConn.ReadJSON(&response); err != nil || response["type"] != "response.completed" {
		t.Fatalf("completed turn returned %v, %v", response, err)
	}
	deadline = time.Now().Add(5 * time.Second)
	for {
		sessions := snapshot().Sessions
		if len(sessions) != 2 {
			t.Fatalf("unexpected sessions after a completed turn: %+v", sessions)
		}
		if finished := sessions[1]; finished.Turns == 1 && !finished.Active && finished.Channel != nil && *finished.Channel == "sockets" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("completed turn was not recorded: %+v", sessions)
		}
		time.Sleep(time.Millisecond * 10)
	}

	stop()
	for _, conn := range []*websocket.Conn{secondConn, thirdConn} {
		if _, _, err := conn.ReadMessage(); err == nil {
			t.Fatal("connection remained open after shutdown")
		}
	}
	drain, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	s.sockets.wait(drain)
	if len(snapshot().Sessions) != 0 {
		t.Fatal("shutdown did not release all connection slots")
	}
}
