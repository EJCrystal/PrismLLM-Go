package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
)

func retryAfterHeader(h http.Header) time.Duration {
	raw := strings.TrimSpace(h.Get("Retry-After"))
	n, err := strconv.ParseInt(raw, 10, 64)
	if err != nil || n < 0 {
		return -1
	}
	// An explicit zero still produces a 1 ms cooldown and a 1 s HTTP header.
	return max(time.Millisecond, time.Duration(min(n, 86_400))*time.Second)
}

func (t *proxyTurn) forward(ctx context.Context, req *http.Request, c routing.Candidate, a *requestlog.Attempt, terminal *streamTerminal, canFailOver bool) *proxyFailure {
	client, err := t.server.upstreamClient(ctx, c.Key.EgressProxyID)
	if err != nil {
		return &proxyFailure{status: 502, code: "upstream_unreachable", message: "无法连接出口代理", retry: true}
	}
	if c.Key.EgressProxyID != "" {
		defer client.CloseIdleConnections()
	}
	attempt, cancel := context.WithCancel(ctx)
	defer cancel()
	var timer *time.Timer
	if t.log.Stream {
		timer = time.AfterFunc(config.Milliseconds("FIRST_TOKEN_TIMEOUT_MS", 120000), cancel)
		defer timer.Stop()
	}
	resp, err := client.Do(req.WithContext(attempt))
	if err != nil {
		if attempt.Err() != nil {
			return t.interruption(ctx)
		}
		return &proxyFailure{status: 502, code: "upstream_unreachable", message: "无法连接上游", retry: true}
	}
	defer resp.Body.Close()
	a.StatusCode = resp.StatusCode
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		a.UpstreamErrorStatusCode = resp.StatusCode
		return t.reportUpstream(resp.StatusCode, body, retryAfterHeader(resp.Header), terminal, c.Target)
	}
	if t.log.Stream {
		return t.streamResponse(ctx, attempt, cancel, c, a, resp, timer, terminal, canFailOver)
	}
	limit := upstreamBodyLimit()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(limit)+1))
	if ctx.Err() != nil {
		return t.interruption(ctx)
	}
	if err != nil || len(raw) > limit || len(raw) == 0 {
		return &proxyFailure{status: 502, code: "upstream_invalid_response", message: "上游响应无效或超过大小限制", retry: true}
	}
	var info struct {
		Model string
		Error json.RawMessage
	}
	_ = json.Unmarshal(raw, &info)
	a.UpstreamReportedModel = info.Model
	if c.Target == protocol.Responses {
		var body fields
		if json.Unmarshal(raw, &body) == nil {
			outcome := protocol.ResponsesTerminal(body, false)
			a.ErrorCode, a.OutputLimitReached = outcome.Code, outcome.OutputLimit
		}
	} else if c.Target != protocol.Chat && len(info.Error) > 0 && string(info.Error) != "null" {
		a.UpstreamErrorStatusCode = resp.StatusCode
		return t.reportUpstream(502, raw, -1, terminal, "")
	}
	l := &t.log
	data, usage, err := protocol.ForChannel(c.Channel.ID).Response(c.Target, l.Protocol, l.Alias, raw)
	l.Usage = usage
	l.UsageKnown = usage.Fields != 0
	if c.Target == protocol.Chat && len(info.Error) > 0 && string(info.Error) != "null" {
		if envelope, parseErr := httpapi.DecodeObject(raw); parseErr == nil {
			f, replay := t.chatError(ctx, c, a, terminal, envelope, raw, retryAfterHeader(resp.Header), canFailOver)
			if f != nil {
				if replay {
					f.chatReplay = raw
				}
				return f
			}
			return t.writeResponse(raw, resp.StatusCode, false)
		}
	}
	if err != nil {
		return &proxyFailure{status: 502, code: "protocol_conversion_failed", message: "无法转换上游响应", retry: true}
	}
	if c.Channel.RequestPassthrough && c.Target == protocol.Responses && a.ErrorCode == "" {
		passResponseHeaders(t.w.Header(), resp.Header)
	}
	return t.writeResponse(data, resp.StatusCode, false)
}

// Reset the inactivity deadline on actual upstream bytes, including comments
// that the protocol converter consumes without emitting a client event.
type timedReader struct {
	io.Reader
	timer   *time.Timer
	idle    time.Duration
	started bool
}

func (r *timedReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 && r.started {
		r.timer.Reset(r.idle)
	}
	return n, err
}

func upstreamBodyLimit() int {
	return max(1, config.Int("UPSTREAM_BODY_LIMIT_BYTES", 32<<20))
}

func (t *proxyTurn) streamResponse(ctx, attempt context.Context, cancel context.CancelFunc, c routing.Candidate, a *requestlog.Attempt, resp *http.Response, timer *time.Timer, terminal *streamTerminal, canFailOver bool) *proxyFailure {
	l := &t.log
	src := &timedReader{Reader: resp.Body, timer: timer, idle: config.Milliseconds("IDLE_TIMEOUT_MS", 60000)}
	var disconnected *proxyFailure
	emit := func(chunk []byte) error {
		if len(chunk) == 0 {
			return nil
		}
		if !t.committed && c.Channel.RequestPassthrough && c.Target == protocol.Responses {
			passResponseHeaders(t.w.Header(), resp.Header)
		}
		disconnected = t.writeResponse(chunk, resp.StatusCode, true)
		if disconnected != nil {
			return io.ErrClosedPipe
		}
		return nil
	}
	observed := protocol.StreamObservation{FirstToken: func() {
		if l.FirstTokenMs == 0 {
			src.started = true
			src.timer.Reset(src.idle)
			t.recordFirstToken(c, a, terminal)
		}
	}, BeginChatTail: func() func() {
		wait := 100 * time.Millisecond
		if deadline, ok := ctx.Deadline(); ok {
			wait = min(wait, time.Until(deadline)/10)
		}
		tailTimer := time.AfterFunc(wait, cancel)
		return func() { tailTimer.Stop() }
	}}
	observed.LineLimit = max(1, config.Int("SSE_LINE_LIMIT_BYTES", 4<<20))
	observed.NativeEventLimit = max(observed.LineLimit, upstreamBodyLimit())
	observed.PrefixLimit = max(1, config.Int("SSE_PREFIX_LIMIT_BYTES", 2<<20))
	var responseFailure, chatFailure *proxyFailure
	if c.Target == protocol.Messages || c.Target == protocol.Gemini {
		retryAfter := retryAfterHeader(resp.Header)
		observed.ProviderError = func(event fields, raw []byte) bool {
			status := providerStreamStatus(c.Target, event)
			f := t.reportUpstream(status, raw, retryAfter, terminal, c.Target)
			a.UpstreamErrorStatusCode, a.UpstreamErrorCode = status, l.UpstreamErrorCode
			terminal.retryAfter = f.retryAfter
			if !t.committed {
				action, err := t.server.keyPolicy.RequestAction(ctx, c, a.StatusCode, a.UpstreamErrorCode, l.UpstreamErrorBody)
				if err != nil && ctx.Err() == nil {
					log.Printf("resolve %s key rule: %v", c.Target, err)
				}
				terminal.requestAction = []string{action}
				if action == "FAILOVER" || canFailOver && f.retry && action != "FAIL_FAST" {
					f.retry = true
					responseFailure = f
					return true
				}
			}
			a.ErrorCode, a.ErrorMessage = c.Target+"_failed", "上游响应失败"
			l.ErrorMessage = a.ErrorMessage
			return false
		}
	}
	if c.Target == protocol.Chat {
		retryAfter := retryAfterHeader(resp.Header)
		observed.ChatError = func(envelope fields, raw []byte) (abort, replay bool) {
			chatFailure, replay = t.chatError(ctx, c, a, terminal, envelope, raw, retryAfter, canFailOver)
			return chatFailure != nil, replay
		}
	}
	if c.Target == protocol.Responses && l.Protocol == protocol.Responses {
		observed.ResponsesEvent = func(event fields, outcome protocol.ResponsesOutcome, raw []byte) error {
			detail, limited := t.recordResponsesTerminal(event, outcome, raw, a, terminal, retryAfterHeader(resp.Header))
			if outcome.Code != "responses_failed" || detail == nil || t.committed {
				return nil
			}
			action, err := t.server.keyPolicy.RequestAction(ctx, c, a.StatusCode, a.UpstreamErrorCode, terminal.ruleBody)
			if err != nil && ctx.Err() == nil {
				log.Printf("resolve Responses key rule: %v", err)
			}
			terminal.requestAction = []string{action}
			if !limited && action != "FAILOVER" {
				return nil
			}
			status, fallback := http.StatusBadGateway, "上游返回错误"
			a.UpstreamErrorStatusCode = a.StatusCode
			if limited {
				status, fallback = http.StatusTooManyRequests, "上游限流"
				a.UpstreamErrorStatusCode = status
			}
			message, _ := detail["message"].(string)
			if message == "" {
				message = fallback
			}
			responseFailure = &proxyFailure{status: status, code: "upstream_error", message: requestlog.ScrubError(message), retry: action != "FAIL_FAST", retryAfter: terminal.retryAfter}
			return errResponsesPreCommit
		}
	}
	usage, err := protocol.ForChannel(c.Channel.ID).ObserveStream(attempt, c.Target, l.Protocol, l.Alias, src, emit, &observed)
	l.Usage, l.UsageKnown = usage, observed.UsageKnown
	if c.Target == protocol.Responses {
		a.ErrorCode, a.OutputLimitReached = observed.Responses.Code, observed.Responses.OutputLimit
	}
	if disconnected != nil {
		return disconnected
	}
	if chatFailure != nil {
		if ctx.Err() != nil {
			return t.interruption(ctx)
		}
		chatFailure.chatReplay = observed.ChatReplay
		return chatFailure
	}
	if (a.ErrorCode == "chat_failed" || a.ErrorCode == "messages_failed" || a.ErrorCode == "gemini_failed") && t.committed && ctx.Err() == nil {
		return nil
	}
	if responseFailure != nil {
		return responseFailure
	}
	if err == nil {
		return nil
	}
	var sse *protocol.StreamError
	if errors.As(err, &sse) {
		if a.ErrorCode == "" {
			l.UpstreamErrorCode = sse.Code
		}
		if t.committed && c.Target == protocol.Responses && l.Protocol == protocol.Responses && a.ErrorCode != "" {
			a.ErrorMessage = requestlog.ScrubError(sse.Message)
			l.ErrorMessage = a.ErrorMessage
			return nil
		}
		return &proxyFailure{status: 502, code: sse.Code, message: requestlog.ScrubError(sse.Message), retry: !t.committed, streamError: true}
	}
	if attempt.Err() != nil {
		return t.interruption(ctx)
	}
	if errors.Is(err, protocol.ErrEventTooLarge) {
		return &proxyFailure{status: 502, code: "upstream_event_too_large", message: "上游流单个事件超过大小上限", retry: !t.committed, streamError: true}
	}
	if errors.Is(err, protocol.ErrPrefixTooLarge) {
		return failure(502, "upstream_prefix_too_large", "上游首数据前的缓冲超过大小上限")
	}
	if !t.committed {
		return &proxyFailure{status: 502, code: "upstream_empty_stream", message: "上游未返回有效数据", retry: true}
	}
	return failure(502, "stream_interrupted", "上游流式响应中断")
}

var errResponsesPreCommit = errors.New("upstream Responses SSE failed before commit")

// providerStreamStatus recovers the provider status inside a successful HTTP stream.
func providerStreamStatus(provider string, event fields) int {
	detail, _ := event["error"].(fields)
	if provider == protocol.Gemini {
		status, _ := strconv.Atoi(errorText(detail["code"]))
		if status >= 400 && status <= 599 {
			return status
		}
		return http.StatusInternalServerError
	}
	switch detail["type"] {
	case "invalid_request_error":
		return http.StatusBadRequest
	case "authentication_error":
		return http.StatusUnauthorized
	case "permission_error":
		return http.StatusForbidden
	case "not_found_error":
		return http.StatusNotFound
	case "rate_limit_error":
		return http.StatusTooManyRequests
	case "overloaded_error":
		return 529
	default:
		return http.StatusInternalServerError
	}
}

// streamTerminal keeps rule input separate from the request log diagnostic.
type streamTerminal struct {
	started              time.Time
	cooldown             *routing.CooldownPermit
	ruleBody             string
	requestAction        []string
	retryAfter           time.Duration
	incompleteCompletion bool
	shapeRefused         bool
	pseudo400            bool
	chatRetryable        bool
}

func (t *proxyTurn) recordResponsesTerminal(event fields, outcome protocol.ResponsesOutcome, raw []byte, a *requestlog.Attempt, terminal *streamTerminal, retryAfter time.Duration) (fields, bool) {
	if outcome.Code != "responses_failed" && outcome.Code != "responses_incomplete" {
		return nil, false
	}
	t.log.UpstreamErrorBody = responsesDiagnostic(event)
	terminal.ruleBody = responsesRuleBody(event, raw)
	if outcome.Code != "responses_failed" {
		terminal.incompleteCompletion = event["type"] == "response.completed" || event["type"] == "response.done"
		return nil, false
	}
	detail, code, limited := protocol.ResponsesFailure(event)
	t.log.UpstreamErrorCode, a.UpstreamErrorCode = code, code
	if limited {
		a.UpstreamErrorStatusCode = http.StatusTooManyRequests
		a.Retryable = true
		if retryAfter < 0 {
			retryAfter = rateLimitRetryDelay(detail)
		}
		terminal.retryAfter = retryAfter
	}
	return detail, limited
}

func responsesRuleBody(event fields, raw []byte) string {
	if response, ok := event["response"].(fields); ok {
		if _, exists := response["output"]; exists {
			response = maps.Clone(response)
			delete(response, "output")
			event = maps.Clone(event)
			event["response"] = response
			raw, _ = json.Marshal(event)
		}
	}
	return requestlog.Clip(string(raw), 8192)
}

// Keep generated output and arbitrary metadata out of diagnostics.
func responsesDiagnostic(event fields) string {
	retain := func(input fields) fields {
		out := fields{}
		for _, key := range []string{"type", "id", "status", "error", "incomplete_details", "code", "message", "param", "sequence_number"} {
			if value, ok := input[key]; ok {
				out[key] = value
			}
		}
		return out
	}
	diagnostic := retain(event)
	if response, ok := event["response"].(fields); ok {
		diagnostic["response"] = retain(response)
	}
	raw, _ := json.Marshal(diagnostic)
	return string(raw)
}
func (t *proxyTurn) writeResponse(data []byte, status int, stream bool) *proxyFailure {
	if !t.committed {
		if stream {
			t.w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			t.w.Header().Set("Cache-Control", "no-cache")
			t.w.Header().Set("X-Accel-Buffering", "no")
		} else {
			t.w.Header().Set("Content-Type", "application/json; charset=utf-8")
		}
		t.log.StatusCode = status
		t.committedStatus = status
		t.w.WriteHeader(status)
		t.committed = true
	}
	n, err := t.w.Write(data)
	t.bytesOut += int64(n)
	if err == nil && stream {
		err = http.NewResponseController(t.w).Flush()
	}
	if err != nil {
		return failure(499, "client_disconnect", "客户端连接已断开")
	}
	return nil
}
