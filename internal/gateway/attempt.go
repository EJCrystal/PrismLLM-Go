package gateway

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"slices"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
)

func (t *proxyTurn) candidates(ctx context.Context) ([]routing.Candidate, *proxyFailure) {
	l, client := &t.log, t.client
	if !client.AllowsModel(l.Alias) {
		return nil, failure(403, "model_access_denied", "调用方密钥无权访问此模型")
	}
	routes, err := t.server.routing.Catalog(ctx)
	if err != nil {
		return nil, storageFailure(err)
	}
	route := routes[l.Alias]
	if route != nil && !route.Mapped && route.Mismatch {
		return nil, failure(400, "passthrough_model_mismatch", "请求透传要求模型 ID 与上游模型名一致")
	}
	if route == nil || !route.Mapped {
		return nil, failure(404, "model_not_found", "模型不存在或没有可用渠道")
	}
	var pool []routing.Candidate
	var allowed, supported, conflict, wsRejected bool
	for _, c := range route.Pool {
		if !client.AllowsRoute(c.Channel.ID, c.Key.ID) {
			continue
		}
		allowed = true
		if !c.Supports(l.Protocol) {
			continue
		}
		supported = true
		if c.Selectable() != "" || c.Policy.Disabled {
			continue
		}
		if t.ws != nil && !t.ws.eligible(c) {
			wsRejected = true
			continue
		}
		if c.Channel.RequestPassthrough && t.mask.Masked {
			conflict = true
			continue
		}
		c.Target = l.Protocol
		if !slices.Contains(c.Protocols, l.Protocol) {
			for _, p := range []string{protocol.Chat, protocol.Responses, protocol.Messages, protocol.Gemini} {
				if slices.Contains(c.Protocols, p) {
					c.Target = p
					break
				}
			}
		}
		pool = append(pool, c)
	}
	switch {
	case len(pool) > 0:
		return pool, nil
	case !allowed && len(route.Pool) > 0:
		return nil, failure(403, "route_access_denied", "调用方密钥无权使用此模型的渠道或密钥")
	case !supported && allowed:
		return nil, failure(400, "protocol_not_supported", "此模型没有支持当前协议的渠道")
	case conflict:
		return nil, failure(400, "passthrough_redaction_conflict", "请求命中脱敏规则，无法原样透传")
	case t.ws != nil && t.ws.upstream != nil:
		return nil, failure(400, "websocket_route_changed", "当前连接的模型、渠道或凭据已不可用，请重新连接")
	case wsRejected:
		return nil, failure(400, "websocket_not_supported", "该模型没有启用原生 Responses WebSocket 透传的渠道")
	default:
		return nil, failure(503, "model_credentials_unavailable", "该模型当前没有可用的上游凭据")
	}
}

func (t *proxyTurn) route(ctx context.Context, pool []routing.Candidate) *proxyFailure {
	s, l := t.server, &t.log
	cooling, err := routing.Cooldowns(ctx, s.db)
	if err != nil {
		return storageFailure(err)
	}
	s.routing.Schedule(pool, l.Protocol, l.Stream, t.affinity, cooling, true)
	t.trace = s.routing.StartTrace(pool, l)
	budget := max(1, config.Int("MAX_ATTEMPTS", 2))
	var last *proxyFailure
	for _, c := range pool {
		if ctx.Err() != nil {
			return t.interruption(ctx)
		}
		a := requestlog.Attempt{ChannelID: c.Channel.ID, ChannelName: c.Channel.Name, ChannelKeyID: c.Key.ID, ChannelKeyName: c.Key.Name, UpstreamModel: c.Upstream, UpstreamProtocol: c.Target}
		if last != nil {
			a.FailoverReason = last.code
		}
		f := t.attempt(ctx, c, &a)
		l.Attempts = append(l.Attempts, a)
		if f == nil {
			s.routing.Remember(t.affinity, c.ID())
			return nil
		}
		if a.Skipped {
			t.trace.Attempt(c, a.SkipReason)
			if last == nil {
				last = f
			}
			continue
		}
		budget--
		if !f.retry || budget == 0 || t.committed || t.ws != nil {
			return f
		}
		last = f
	}
	if last == nil {
		return failure(503, "no_candidate", "没有可用的上游渠道")
	}
	return last
}

func (t *proxyTurn) attempt(ctx context.Context, c routing.Candidate, a *requestlog.Attempt) *proxyFailure {
	s, l := t.server, &t.log
	body, stream := l.Body, l.Stream
	search := t.search != nil && c.Target == protocol.Chat
	if search {
		body, stream = t.search.request, false
	}
	req, f := t.prepare(ctx, c, body, stream)
	if f != nil {
		if f.retry {
			a.Skipped = true
			a.SkipReason = f.code
		}
		return f
	}
	req.Header.Set("traceparent", t.traceparent)
	price, err := s.logs.ResolvePrice(ctx, c.Channel.ID, c.Upstream, l.Alias)
	if err != nil {
		return storageFailure(err)
	}
	release, reason, after := s.routing.Admit(c.Key.ID, c.Channel.ID, c.Upstream, c.Key.RateLimit)
	if release == nil {
		a.Skipped = true
		a.SkipReason = "key_rate_limit_rpm"
		if reason == "concurrency_limit_exceeded" {
			a.SkipReason = "key_rate_limit_concurrency"
		}
		return &proxyFailure{status: 429, code: "upstream_key_rate_limit_exceeded", message: "上游密钥已达到限流阈值", retryAfter: after}
	}
	defer release()
	lease, err := s.usage.Reserve(ctx, c.Key.ID, true)
	if err != nil {
		return storageFailure(err)
	}
	if lease.Blocked {
		a.Skipped = true
		a.SkipReason = map[string]string{"daily_token_quota_exceeded": "key_rate_limit_daily_tokens", "daily_cost_quota_exceeded": "key_rate_limit_daily_usd", "daily_request_quota_exceeded": "key_rate_limit_daily_requests"}[lease.Reason]
		return &proxyFailure{status: 429, code: "upstream_key_rate_limit_exceeded", message: "上游密钥今日额度已用尽", retryAfter: max(1, int(time.Until(lease.ResetAt).Seconds()))}
	}
	ok, err := s.keyPolicy.LeaseProbe(ctx, c.Key)
	if err != nil {
		return storageFailure(err)
	}
	if !ok {
		a.Skipped = true
		a.SkipReason = "key_probe_busy"
		return failure(503, "model_credentials_unavailable", "当前凭据正在探测")
	}
	t.upstreamLease = lease
	l.ChannelID, l.ChannelName, l.ChannelKeyID, l.ChannelKeyName = c.Channel.ID, c.Channel.Name, c.Key.ID, c.Key.Name
	l.UpstreamModel, l.UpstreamProtocol, l.Price = c.Upstream, c.Target, price
	l.FailureStage = "upstream"
	l.UpstreamErrorBody = ""
	l.UpstreamErrorCode = ""
	l.Usage = protocol.Usage{}
	l.UsageKnown = false
	l.FirstTokenMs = 0
	t.trace.Attempt(c, "")
	started := time.Now().UnixMilli()
	s.admin.ProvidersChanged()
	switch {
	case t.ws != nil:
		f = t.exchange(ctx, req, c)
	case search:
		f = t.runSearch(ctx, req, c, a)
	default:
		f = t.forward(ctx, req, c, a)
	}
	a.ElapsedMs = time.Now().UnixMilli() - started
	if l.FirstTokenMs > 0 {
		a.FirstTokenMs = max(1, l.FirstTokenMs+l.CreatedAt-started)
	}
	a.Committed = t.committed
	a.StatusCode = l.StatusCode
	retryAfter := 0
	if f != nil {
		a.ErrorCode, a.ErrorMessage, a.StatusCode, a.Retryable = f.code, f.message, f.status, f.retry
		a.UpstreamErrorCode = l.UpstreamErrorCode
		retryAfter = f.retryAfter
	}
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	if err = s.keyPolicy.RecordOutcome(cleanup, c, a, l.UpstreamErrorBody); err != nil {
		log.Printf("record key outcome: %v", err)
	}
	if err = s.routing.RecordCooldown(cleanup, c, *a, retryAfter); err != nil {
		log.Printf("record cooldown: %v", err)
	}
	if f != nil {
		f.retry = a.Retryable && !t.committed
	}
	s.notifications.Observe(*a)
	t.trace.EndAttempt(c, *a)
	return f
}

func (t *proxyTurn) interruption(ctx context.Context) *proxyFailure {
	if ctx.Err() == context.Canceled {
		return failure(499, "client_cancelled", "客户端已取消请求")
	}
	if t.committed {
		return failure(504, "stream_timeout", "上游流式响应超时")
	}
	return &proxyFailure{status: 504, code: "upstream_timeout", message: "上游请求超时", retry: true}
}
func (t *proxyTurn) reportUpstream(status int, body []byte, retryAfter int) *proxyFailure {
	var data struct {
		Error struct {
			Code          any
			Type, Message string
		}
		Message string
	}
	_ = json.Unmarshal(body, &data)
	code, _ := data.Error.Code.(string)
	if code == "" {
		code = data.Error.Type
	}
	msg := data.Error.Message
	if msg == "" {
		msg = data.Message
	}
	if msg == "" {
		msg = "上游请求失败"
	}
	t.log.UpstreamErrorCode = code
	t.log.UpstreamErrorBody = string(body)
	retry := status >= 500 || status == 401 || status == 403 || status == 404 || status == 408 || status == 429 || protocol.ShapeRefusal(status, body)
	if status < 400 || status == 401 || status == 403 || status == 404 {
		status = http.StatusBadGateway
	}
	return &proxyFailure{status: status, code: "upstream_error", message: requestlog.ScrubError(msg), retry: retry, retryAfter: retryAfter}
}
