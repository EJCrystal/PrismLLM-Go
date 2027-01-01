package gateway

import (
	"context"

	"errors"
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/client"
	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
	"github.com/EJCrystal/PrismLLM-Go/internal/upstream"
	"github.com/EJCrystal/PrismLLM-Go/internal/usage"
)

type proxyTurn struct {
	server                         *Server
	r                              *http.Request
	w                              http.ResponseWriter
	ws                             *responsesSocket
	client                         *client.Key
	log                            requestlog.Entry
	trace                          *routing.Trace
	session, affinity, traceparent string
	committed                      bool
	committedStatus                int
	priorChannel, retryReason      string
	bytesOut                       int64
	body                           []byte
	clientLease                    usage.Lease
	upstreamCharges                []usage.Charge
}

type proxyFailure struct {
	status          int
	code, message   string
	retry           bool
	retryAfter      time.Duration
	streamError     bool
	chatReplay      []byte
	nativeErrorBody []byte
}

func failure(status int, code, msg string) *proxyFailure {
	return &proxyFailure{status: status, code: code, message: msg}
}
func bodyLimit() int { return config.Int("REQUEST_BODY_LIMIT_BYTES", 10<<20) }

func (s *Server) registerProxy(m *http.ServeMux) {
	m.HandleFunc("GET /v1/models", s.models)
	m.HandleFunc("GET /v1beta/models", s.models)
	m.HandleFunc("GET /v1/responses", s.responsesSocket)
	for path, p := range map[string]string{
		"/v1/chat/completions": protocol.Chat, "/v1/responses": protocol.Responses, "/v1/messages": protocol.Messages,
		"/v1/models/{action...}": protocol.Gemini, "/v1beta/models/{action...}": protocol.Gemini,
	} {
		m.HandleFunc("POST "+path, func(w http.ResponseWriter, r *http.Request) {
			t := s.newTurn(w, r, p, nil)
			t.serve(nil)
		})
	}
}

var tracePattern = regexp.MustCompile("^00-([a-f0-9]{32})-([a-f0-9]{16})-([a-f0-9]{2})$")

func (s *Server) newTurn(w http.ResponseWriter, r *http.Request, p string, ws *responsesSocket) *proxyTurn {
	id := store.NewID()
	traceID, flags := strings.ReplaceAll(store.NewID(), "-", ""), "01"
	if match := tracePattern.FindStringSubmatch(r.Header.Get("traceparent")); match != nil && strings.Trim(match[1], "0") != "" && strings.Trim(match[2], "0") != "" {
		traceID, flags = match[1], match[3]
	}
	parent := "00-" + traceID + "-" + strings.ReplaceAll(store.NewID(), "-", "")[:16] + "-" + flags
	if ws == nil {
		w.Header().Set("X-Request-Id", id)
		w.Header().Set("X-Trace-Id", traceID)
		w.Header().Set("traceparent", parent)
	}
	return &proxyTurn{server: s, r: r, w: w, ws: ws, traceparent: parent, log: requestlog.Entry{RequestID: id, TraceID: traceID, CreatedAt: time.Now().UnixMilli(), ClientIP: s.sourceIP(r), ClientUserAgent: r.UserAgent(), Protocol: p, Alias: "unknown", FailureStage: "request"}}
}

func (f *proxyFailure) envelope(p string) fields {
	kind := map[int]string{400: "invalid_request_error", 401: "authentication_error", 403: "permission_error", 404: "not_found_error", 413: "request_too_large", 429: "rate_limit_error"}[f.status]
	if kind == "" {
		kind = "api_error"
	}
	switch p {
	case protocol.Messages:
		return fields{"type": "error", "error": fields{"type": kind, "message": f.message}}
	case protocol.Gemini:
		status := map[int]string{400: "INVALID_ARGUMENT", 401: "UNAUTHENTICATED", 403: "PERMISSION_DENIED", 404: "NOT_FOUND", 413: "INVALID_ARGUMENT", 429: "RESOURCE_EXHAUSTED", 503: "UNAVAILABLE", 504: "DEADLINE_EXCEEDED"}[f.status]
		if status == "" {
			status = "INTERNAL"
		}
		return fields{"error": fields{"code": f.status, "status": status, "message": f.message}}
	default:
		return fields{"error": fields{"type": kind, "message": f.message, "code": f.code}}
	}
}
func (f *proxyFailure) respond(w http.ResponseWriter, p string) {
	w.Header().Set("X-Prism-Error-Code", f.code)
	if f.retryAfter > 0 {
		seconds := f.retryAfter / time.Second
		if f.retryAfter%time.Second > 0 {
			seconds++
		}
		w.Header().Set("Retry-After", strconv.FormatInt(int64(seconds), 10))
	}
	if f.nativeErrorBody != nil && (p == protocol.Messages || p == protocol.Gemini) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.status)
		_, _ = w.Write(f.nativeErrorBody)
		return
	}
	httpapi.JSON(w, f.status, f.envelope(p))
}
func (s *Server) authenticate(r *http.Request, p string) (*client.Key, *proxyFailure) {
	if s.stopping.Load() {
		return nil, failure(503, "gateway_shutting_down", "网关正在停止")
	}
	raw := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	if len(r.Header.Values("Authorization")) == 0 {
		switch p {
		case protocol.Messages:
			raw = r.Header.Get("X-Api-Key")
		case protocol.Gemini:
			raw = r.Header.Get("X-Goog-Api-Key")
			if len(r.Header.Values("X-Goog-Api-Key")) == 0 {
				raw = r.URL.Query().Get("key")
			}
		}
	}
	raw = strings.TrimSpace(raw)
	denied := failure(401, "invalid_api_key", "调用方密钥无效")
	if !strings.HasPrefix(raw, "sk-gw-") {
		return nil, denied
	}
	k, err := s.clients.Lookup(r.Context(), raw)
	if err != nil {
		return nil, storageFailure(err)
	}
	if k == nil {
		return nil, denied
	}
	if !k.AllowsIP(s.sourceIP(r)) {
		return k, failure(403, "ip_access_denied", "当前 IP 不允许使用此调用方密钥")
	}
	return k, nil
}
func storageFailure(err error) *proxyFailure {
	log.Printf("proxy storage: %v", err)
	return failure(503, "storage_unavailable", "存储操作失败")
}
func (s *Server) models(w http.ResponseWriter, r *http.Request) {
	p := ""
	if r.URL.Path == "/v1beta/models" {
		p = protocol.Gemini
	}
	client, f := s.authenticate(r, p)
	if f != nil {
		f.respond(w, p)
		return
	}
	routes, err := s.routing.Catalog(r.Context())
	if err != nil {
		storageFailure(err).respond(w, p)
		return
	}
	ids := []string{}
	for id, route := range routes {
		if !client.AllowsModel(id) {
			continue
		}
		for _, c := range route.Pool {
			if c.Selectable() != "" || !client.AllowsRoute(c.Channel.ID, c.Key.ID, c.Channel.RequestPassthrough) {
				continue
			}
			if p == protocol.Gemini && !slices.Contains(c.Protocols, p) {
				continue
			}
			ids = append(ids, id)
			break
		}
	}
	sort.Strings(ids)
	items := []fields{}
	for _, id := range ids {
		if p == protocol.Gemini {
			items = append(items, fields{"name": "models/" + id, "displayName": id, "supportedGenerationMethods": []string{"generateContent", "streamGenerateContent"}})
		} else {
			items = append(items, fields{"id": id, "object": "model", "created": 0, "owned_by": "PrismLLM"})
		}
	}
	if p == protocol.Gemini {
		httpapi.JSON(w, 200, fields{"models": items})
		return
	}
	httpapi.JSON(w, 200, fields{"object": "list", "data": items})
}

func (t *proxyTurn) serve(frame []byte) *proxyFailure {
	s, l := t.server, &t.log
	s.requests.Add(1)
	f := t.execute(frame)
	if f != nil {
		s.failures.Add(1)
		l.StatusCode, l.ErrorCode, l.ErrorMessage = f.status, f.code, f.message
		if f.status == 499 {
			l.FailureStage = "client"
		} else if t.committed && l.Stream {
			l.FailureStage = "streaming"
		}
		if !t.committed && t.ws == nil {
			f.respond(t.w, l.Protocol)
		}
	} else if l.ErrorCode == "" {
		l.FailureStage = ""
	} else if l.Stream {
		l.FailureStage = "streaming"
	}
	l.TotalMs = time.Now().UnixMilli() - l.CreatedAt
	status := l.StatusCode
	if t.committed {
		status = t.committedStatus
	}
	s.telemetry.Request(l.Alias, l.ChannelID, status, l.TotalMs, l.ErrorCode != "")
	if l.UsageKnown && l.ChannelID != "" {
		s.telemetry.Tokens(l.Alias, "input", l.Usage.Input)
		s.telemetry.Tokens(l.Alias, "output", l.Usage.Output)
		s.telemetry.Tokens(l.Alias, "cached", l.Usage.Cached)
		s.telemetry.Tokens(l.Alias, "total", l.Usage.Total)
	}
	t.trace.End(t.bytesOut)
	_, err := s.usage.Finish(t.r.Context(), *l, t.clientLease, t.upstreamCharges)
	if err != nil {
		log.Printf("request %s settlement: %v", l.RequestID, err)
	}
	return f
}
func (t *proxyTurn) execute(frame []byte) *proxyFailure {
	s, l, ctx := t.server, &t.log, t.r.Context()
	if !s.durableStorageReady() {
		return failure(http.StatusServiceUnavailable, "durable_storage_unavailable", "持久补偿存储不可用，请检查磁盘")
	}
	client, f := s.authenticate(t.r, l.Protocol)
	if client != nil {
		l.ClientKeyID, l.ClientKeyName = client.ID, client.Name
		t.client = client
	}
	if f != nil {
		return f
	}
	release, reason, after := s.routing.AdmitClient(client.ID, client.Limits)
	if release == nil {
		s.telemetry.QuotaRejected(reason)
		return &proxyFailure{status: 429, code: reason, message: "调用方请求过于频繁", retryAfter: time.Duration(after) * time.Second}
	}
	var err error
	t.clientLease, err = s.usage.Reserve(ctx, client.ID, false)
	refund := err != nil || t.clientLease.Blocked
	defer release(refund)
	if errors.Is(err, usage.ErrSettlementPending) {
		return failure(503, "quota_settlement_pending", "用量结算正在恢复，请稍后重试")
	}
	if err != nil {
		return storageFailure(err)
	}
	if lease := t.clientLease; lease.Blocked {
		s.telemetry.QuotaRejected(lease.Reason)
		return &proxyFailure{status: 429, code: lease.Reason, message: "调用方今日额度已用尽", retryAfter: max(time.Second, time.Until(lease.ResetAt))}
	}
	limit := bodyLimit()
	if t.ws == nil && t.r.ContentLength > int64(limit) {
		return failure(413, "request_too_large", "请求体超过大小限制")
	}
	policy, policyErr := s.logs.RetentionPolicy(ctx)
	if policyErr != nil {
		policy.BodyEnabled = false
	}
	if t.ws == nil {
		frame, err = io.ReadAll(io.LimitReader(t.r.Body, int64(limit)+1))
	}
	l.CaptureBody(frame, err == nil && len(frame) <= limit, policy)
	if len(frame) > limit {
		return failure(413, "request_too_large", "请求体超过大小限制")
	}
	if err != nil {
		return failure(400, "invalid_json", "读取请求失败")
	}
	data, err := httpapi.DecodeObject(frame)
	if err != nil || !utf8.Valid(frame) {
		return failure(400, "invalid_json", "请求体必须是 JSON 对象")
	}
	if f = t.readOptions(data); f != nil {
		return f
	}
	if l.Stream {
		s.telemetry.BeginStream()
		defer s.telemetry.EndStream()
	}
	t.body = frame
	timeout := s.totalTimeout
	if l.ReasoningMode == "persistent" {
		timeout = s.persistentTimeout
	}
	// Authentication, reading and all attempts share a single budget for this turn.
	ctx, cancel := context.WithDeadline(ctx, time.UnixMilli(l.CreatedAt).Add(timeout))
	defer cancel()
	if ctx.Err() != nil {
		return t.interruption(ctx)
	}
	l.FailureStage = "routing"
	pool, f := t.candidates(ctx)
	if f != nil {
		return f
	}
	return t.route(ctx, pool)
}
func (t *proxyTurn) readOptions(data fields) *proxyFailure {
	l := &t.log
	if l.Protocol == protocol.Gemini {
		path := t.r.PathValue("action")
		i := strings.LastIndexByte(path, ':')
		if i < 0 || (path[i+1:] != "generateContent" && path[i+1:] != "streamGenerateContent") {
			return failure(404, "unsupported_gemini_action", "仅支持 generateContent 和 streamGenerateContent")
		}
		l.Alias, l.Stream = path[:i], path[i+1:] == "streamGenerateContent"
	}
	if l.Protocol != protocol.Gemini {
		l.Alias, _ = data["model"].(string)
		if v, ok := data["stream"]; ok {
			l.Stream, ok = v.(bool)
			if !ok {
				return failure(400, "invalid_stream", "stream 必须是布尔值")
			}
		}
	}
	if t.ws != nil {
		l.Stream = true
		if f := t.ws.validate(data); f != nil {
			return f
		}
	}
	if strings.TrimSpace(l.Alias) == "" {
		return failure(400, "invalid_model", "model 必须是非空字符串")
	}
	mode, effort, valid := protocol.RequestReasoningWithHeader(data, l.Protocol, t.r.Header.Get("X-Codex-Turn-Metadata"), t.ws == nil || t.ws.upstream == nil)
	l.ReasoningMode, l.ReasoningEffort = mode, effort
	if !valid {
		return failure(400, "invalid_reasoning_effort", "推理档位无效")
	}
	t.session, t.affinity = upstream.Conversation(t.r.Header, data, l.ClientKeyID)
	return nil
}
