package gateway

import (
	"context"
	"encoding/json"
	"net/http"
	"reflect"
	"slices"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
	"github.com/gorilla/websocket"
)

type socketMessage struct {
	kind int
	data []byte
}
type responsesSocket struct {
	client, upstream *websocket.Conn
	incoming, events <-chan socketMessage
	ctx              context.Context
	bound            routing.Candidate
	ids              []string
}

// Only one reader owns each socket. The active turn multiplexes upstream
// events and cancellation frames, with bounded backpressure on both sides.
func socketReader(ctx context.Context, conn *websocket.Conn) <-chan socketMessage {
	ch := make(chan socketMessage, 1)
	go func() {
		defer close(ch)
		for {
			kind, data, err := conn.ReadMessage()
			if err != nil {
				return
			}
			select {
			case ch <- socketMessage{kind, data}:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch
}
func (ws *responsesSocket) eligible(c routing.Candidate) bool {
	if !c.Channel.ResponsesWebSocket || !c.Channel.RequestPassthrough || !slices.Contains(c.Protocols, protocol.Responses) {
		return false
	}
	if ws.upstream == nil {
		return true
	}
	prior := ws.bound
	return c.ID() == prior.ID() && c.Key.ConfigVersion == prior.Key.ConfigVersion && c.Key.Ciphertext == prior.Key.Ciphertext && c.Key.EgressProxyID == prior.Key.EgressProxyID &&
		upstreamURL(*c.Channel, protocol.Responses, c.Upstream, true) == upstreamURL(*prior.Channel, protocol.Responses, prior.Upstream, true) &&
		c.Channel.AuthType == prior.Channel.AuthType && c.Channel.ProtocolAuthTypes[protocol.Responses] == prior.Channel.ProtocolAuthTypes[protocol.Responses] &&
		slices.Equal(c.Channel.RequestPassthroughHeaders, prior.Channel.RequestPassthroughHeaders) && reflect.DeepEqual(c.Channel.EgressProxies, prior.Channel.EgressProxies)
}
func (s *Server) responsesSocket(w http.ResponseWriter, r *http.Request) {
	k, f := s.authenticate(r, protocol.Responses)
	if f != nil {
		f.respond(w, protocol.Responses)
		return
	}
	if !websocket.IsWebSocketUpgrade(r) || r.Header.Get("Sec-WebSocket-Version") != "13" || r.Header.Get("Sec-WebSocket-Key") == "" {
		httpapi.Fail(w, 400, "invalid_websocket_handshake", "需要有效的 WebSocket 握手")
		return
	}
	routes, err := s.routing.Catalog(r.Context())
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	ws := &responsesSocket{}
	found := false
	for id, route := range routes {
		if !k.AllowsModel(id) {
			continue
		}
		if slices.ContainsFunc(route.Pool, func(c routing.Candidate) bool {
			return ws.eligible(c) && c.Selectable() == "" && !c.Policy.Disabled && k.AllowsRoute(c.Channel.ID, c.Key.ID)
		}) {
			found = true
			break
		}
	}
	if !found {
		httpapi.Fail(w, 426, "websocket_not_supported", "没有可用的原生 Responses WebSocket 渠道")
		return
	}
	upgrader := websocket.Upgrader{HandshakeTimeout: 10 * time.Second}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(int64(bodyLimit()))
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	ws.ctx = ctx
	ws.client = conn
	ws.incoming = socketReader(ctx, conn)
	defer func() {
		if ws.upstream != nil {
			ws.upstream.Close()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case msg, ok := <-ws.incoming:
			if !ok {
				return
			}
			if msg.kind != websocket.TextMessage || !utf8.Valid(msg.data) {
				ws.reject(failure(400, "invalid_websocket_frame", "仅支持 UTF-8 JSON 文本消息"))
				return
			}
			t := s.newTurn(w, r.WithContext(ctx), protocol.Responses, ws)
			if f := t.serve(msg.data); f != nil {
				if f.code == "responses_cancelled" {
					continue
				}
				if f.code != "responses_failed" && f.code != "responses_incomplete" && f.status != 499 {
					ws.reject(f)
				}
				return
			}
		}
	}
}
func (ws *responsesSocket) reject(f *proxyFailure) {
	body := f.envelope(protocol.Responses)
	body["status"] = f.status
	body["type"] = "error"
	ws.client.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_ = ws.client.WriteJSON(body)
}
func (ws *responsesSocket) validate(data fields) *proxyFailure {
	if data["type"] != "response.create" {
		return failure(400, "invalid_websocket_event", "需要 response.create 文本事件")
	}
	if prev := data["previous_response_id"]; prev != nil {
		id, _ := prev.(string)
		if !slices.Contains(ws.ids, id) {
			return failure(400, "previous_response_not_found", "当前连接没有对应的历史响应")
		}
	}
	return nil
}
func (ws *responsesSocket) dial(ctx context.Context, req *http.Request, c routing.Candidate, s *Server) *proxyFailure {
	dialer := websocket.Dialer{HandshakeTimeout: config.Milliseconds("CONNECT_TIMEOUT_MS", 30000)}
	if c.Key.EgressProxyID != "" {
		proxy, err := s.proxyURL(ctx, c.Key.EgressProxyID)
		if err != nil {
			return failure(502, "upstream_unreachable", "无法读取出口代理")
		}
		dialer.Proxy = http.ProxyURL(proxy)
	}
	target := *req.URL
	if target.Scheme == "https" {
		target.Scheme = "wss"
	} else {
		target.Scheme = "ws"
	}
	conn, resp, err := dialer.DialContext(ctx, target.String(), req.Header)
	if err != nil {
		if resp != nil {
			resp.Body.Close()
		}
		return failure(502, "upstream_websocket_handshake_failed", "上游 WebSocket 握手失败")
	}
	conn.SetReadLimit(32 << 20)
	ws.upstream = conn
	ws.bound = c
	ws.events = socketReader(ws.ctx, conn)
	return nil
}
func (t *proxyTurn) exchange(ctx context.Context, req *http.Request, c routing.Candidate) *proxyFailure {
	ws := t.ws
	if ws.upstream == nil {
		if f := ws.dial(ctx, req, c, t.server); f != nil {
			return f
		}
	}
	deadline, _ := ctx.Deadline()
	ws.upstream.SetWriteDeadline(deadline)
	ws.client.SetWriteDeadline(deadline)
	closed := failure(502, "upstream_websocket_closed", "上游 WebSocket 已断开")
	if err := ws.upstream.WriteMessage(websocket.TextMessage, t.log.Body); err != nil {
		return closed
	}
	t.committed = true
	t.log.StatusCode = 200
	idle := time.NewTimer(config.Milliseconds("FIRST_TOKEN_TIMEOUT_MS", 120000))
	defer idle.Stop()
	current := ""
	cancelled := false
	for {
		select {
		case <-ctx.Done():
			return t.interruption(ctx)
		case <-idle.C:
			return failure(504, "upstream_timeout", "上游 WebSocket 响应超时")
		case msg, ok := <-ws.incoming:
			if !ok {
				return failure(499, "client_disconnect", "客户端连接已断开")
			}
			control, err := httpapi.DecodeObject(msg.data)
			_, hasID := control["response_id"]
			if err != nil || msg.kind != websocket.TextMessage || control["type"] != "response.cancel" || cancelled || len(control) > 2 || len(control) == 2 && !hasID || hasID && (current == "" || control["response_id"] != current) {
				return failure(400, "invalid_websocket_event", "生成中仅允许取消当前响应")
			}
			cancelled = true
			if ws.upstream.WriteMessage(websocket.TextMessage, msg.data) != nil {
				return closed
			}
		case msg, ok := <-ws.events:
			if !ok {
				return closed
			}
			data, err := httpapi.DecodeObject(msg.data)
			event, _ := data["type"].(string)
			if msg.kind != websocket.TextMessage || !utf8.Valid(msg.data) || err != nil || event == "" {
				return failure(502, "upstream_invalid_response", "上游 WebSocket 事件无效")
			}
			idle.Reset(config.Milliseconds("IDLE_TIMEOUT_MS", 60000))
			if t.log.FirstTokenMs == 0 {
				t.log.FirstTokenMs = max(1, time.Now().UnixMilli()-t.log.CreatedAt)
			}
			resp, _ := data["response"].(fields)
			if id, _ := resp["id"].(string); id != "" && len(id) <= 512 {
				current = id
			}
			if resp["usage"] != nil {
				raw, _ := json.Marshal(resp)
				_, t.log.Usage, _ = protocol.Response(protocol.Responses, protocol.Responses, c.Upstream, raw)
				t.log.UsageKnown = true
			}
			if ws.client.WriteMessage(websocket.TextMessage, msg.data) != nil {
				return failure(499, "client_disconnect", "客户端连接已断开")
			}
			t.bytesOut += int64(len(msg.data))
			switch event {
			case "response.completed", "response.done":
				if current != "" {
					ws.ids = append(ws.ids, current)
					if len(ws.ids) > 64 {
						ws.ids = ws.ids[1:]
					}
				}
				return nil
			case "response.failed", "error":
				return failure(502, "responses_failed", "上游响应失败")
			case "response.incomplete":
				return failure(502, "responses_incomplete", "上游响应未完成")
			case "response.canceled", "response.cancelled":
				return failure(499, "responses_cancelled", "客户端已取消生成")
			}
		}
	}
}
