package gateway

import (
	"context"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
	"github.com/gorilla/websocket"
)

type socketMessage struct {
	tooLarge bool
	kind     int
	data     []byte
}
type responsesSocket struct {
	client, upstream *websocket.Conn
	incoming, events <-chan socketMessage
	ctx              context.Context
	bound            routing.Candidate
	ids              []string
	slot             *socketSession
}

// Only one reader owns each socket. The active turn multiplexes upstream
// events and cancellation frames, with bounded backpressure on both sides.
func socketReader(ctx context.Context, conn *websocket.Conn) <-chan socketMessage {
	ch := make(chan socketMessage, 1)
	go func() {
		defer close(ch)
		for {
			kind, data, err := conn.ReadMessage()
			if errors.Is(err, websocket.ErrReadLimit) {
				select {
				case ch <- socketMessage{tooLarge: true}:
				case <-ctx.Done():
				}
			}
			if err != nil {
				return
			}
			select {
			case ch <- socketMessage{kind: kind, data: data}:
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
	if !s.durableStorageReady() {
		failure(http.StatusServiceUnavailable, "durable_storage_unavailable", "持久补偿存储不可用，请检查磁盘").respond(w, protocol.Responses)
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
			return ws.eligible(c) && c.Selectable() == "" && !c.Policy.Disabled && !s.keyPolicy.Pending(c.Key.ID) && k.AllowsRoute(c.Channel.ID, c.Key.ID, c.Channel.RequestPassthrough)
		}) {
			found = true
			break
		}
	}
	if !found {
		httpapi.Fail(w, 426, "websocket_not_supported", "没有可用的原生 Responses WebSocket 渠道")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	slot, denied := s.sockets.acquire(s.ctx, k.ID, k.MaxConcurrentRequests, cancel)
	switch denied {
	case "shutdown":
		failure(503, "gateway_shutting_down", "网关正在停止").respond(w, protocol.Responses)
		return
	case "key":
		s.telemetry.ResponsesWebSocketRejected(denied)
		failure(429, "key_websocket_limit_exceeded", "调用方 WebSocket 连接已满").respond(w, protocol.Responses)
		return
	case "instance":
		s.telemetry.ResponsesWebSocketRejected(denied)
		failure(503, "websocket_capacity_exceeded", "网关 WebSocket 连接已满").respond(w, protocol.Responses)
		return
	}
	defer s.sockets.release(slot)
	upgrader := websocket.Upgrader{HandshakeTimeout: 10 * time.Second}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()
	conn.SetReadLimit(int64(bodyLimit()))
	stopDownstream := context.AfterFunc(ctx, func() {
		closeSocket(conn, websocket.CloseGoingAway)
		conn.Close()
	})
	defer stopDownstream()
	ws.ctx = ctx
	ws.slot = slot
	ws.client = conn
	ws.incoming = socketReader(ctx, conn)
	defer func() {
		if ws.upstream != nil {
			ws.upstream.Close()
		}
	}()
	idleTimeout := config.Milliseconds("IDLE_TIMEOUT_MS", 60000)
	idle := time.NewTimer(idleTimeout)
	defer idle.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-idle.C:
			closeSocket(conn, websocket.CloseNormalClosure)
			return
		case msg, ok := <-ws.events:
			if msg.tooLarge {
				ws.reject(oversizedUpstreamEvent())
				return
			}
			if !ok {
				ws.reject(failure(502, "upstream_websocket_closed", "上游 WebSocket 已断开"))
				return
			}
			if msg.kind != websocket.TextMessage || !utf8.Valid(msg.data) {
				ws.reject(failure(502, "upstream_invalid_response", "上游 WebSocket 事件无效"))
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if conn.WriteMessage(msg.kind, msg.data) != nil {
				return
			}
		case msg, ok := <-ws.incoming:
			if !ok {
				return
			}
			if msg.kind != websocket.TextMessage || !utf8.Valid(msg.data) {
				ws.reject(failure(400, "invalid_websocket_frame", "仅支持 UTF-8 JSON 文本消息"))
				return
			}
			idle.Stop()
			t := s.newTurn(w, r.WithContext(ctx), protocol.Responses, ws)
			s.sockets.startTurn(slot)
			f := t.serve(msg.data)
			s.sockets.endTurn(slot, f == nil)
			idle.Reset(idleTimeout)
			if f != nil {
				if f.status != 499 {
					ws.reject(f)
				}
				return
			}
		}
	}
}
func closeSocket(conn *websocket.Conn, code int) {
	_ = conn.WriteControl(websocket.CloseMessage, websocket.FormatCloseMessage(code, ""), time.Now().Add(100*time.Millisecond))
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
	conn.SetReadLimit(int64(upstreamBodyLimit()))
	ws.upstream = conn
	ws.bound = c
	s.sockets.setChannel(ws.slot, c.Channel.Name)
	context.AfterFunc(ws.ctx, func() { conn.Close() })
	ws.events = socketReader(ws.ctx, conn)
	return nil
}
func oversizedUpstreamEvent() *proxyFailure {
	return failure(502, "upstream_event_too_large", "上游 WebSocket 事件超过大小限制")
}

func (t *proxyTurn) exchange(ctx context.Context, req *http.Request, c routing.Candidate, a *requestlog.Attempt, terminal *streamTerminal) *proxyFailure {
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
	if err := ws.upstream.WriteMessage(websocket.TextMessage, t.body); err != nil {
		return closed
	}
	t.committed = true
	t.log.StatusCode = http.StatusOK
	t.committedStatus = http.StatusOK
	a.StatusCode = http.StatusSwitchingProtocols
	idle := time.NewTimer(config.Milliseconds("FIRST_TOKEN_TIMEOUT_MS", 120000))
	defer idle.Stop()
	current := ""
	cancelled := false
	var usage protocol.UsageObserver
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
			if msg.tooLarge {
				return oversizedUpstreamEvent()
			}
			if !ok {
				return closed
			}
			data, err := httpapi.DecodeObject(msg.data)
			event, _ := data["type"].(string)
			if msg.kind != websocket.TextMessage || !utf8.Valid(msg.data) || err != nil || event == "" {
				return failure(502, "upstream_invalid_response", "上游 WebSocket 事件无效")
			}
			idle.Reset(config.Milliseconds("IDLE_TIMEOUT_MS", 60000))
			outcome := protocol.ResponsesTerminal(data, true)
			if t.log.FirstTokenMs == 0 && (outcome.Terminal || strings.HasSuffix(event, ".delta")) {
				t.recordFirstToken(c, a, terminal)
			}
			resp, _ := data["response"].(fields)
			if id, _ := resp["id"].(string); id != "" && len(id) <= 512 {
				current = id
			}
			t.log.Usage = usage.Observe(protocol.Responses, data)
			t.log.UsageKnown = t.log.Usage.Fields != 0
			if ws.client.WriteMessage(websocket.TextMessage, msg.data) != nil {
				return failure(499, "client_disconnect", "客户端连接已断开")
			}
			t.bytesOut += int64(len(msg.data))
			if !outcome.Terminal {
				continue
			}
			a.ErrorCode, a.OutputLimitReached = outcome.Code, outcome.OutputLimit
			t.recordResponsesTerminal(data, outcome, msg.data, a, terminal, -1)
			if outcome.Code == "" && current != "" {
				ws.ids = append(ws.ids, current)
				if len(ws.ids) > 64 {
					ws.ids = ws.ids[1:]
				}
			}
			return nil
		}
	}
}
