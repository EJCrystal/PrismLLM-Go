package gateway

import (
	"context"
	"errors"
	"log"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
	"github.com/EJCrystal/PrismLLM-Go/internal/usage"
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
	var allowed, supported, wsRejected bool
	var retryAt int64
	now := time.Now().UnixMilli()
	for _, c := range route.Pool {
		if !client.AllowsRoute(c.Channel.ID, c.Key.ID, c.Channel.RequestPassthrough) {
			continue
		}
		allowed = true
		if !c.Supports(l.Protocol) {
			continue
		}
		supported = true
		if !c.Channel.Enabled || c.Policy.Disabled {
			continue
		}
		if !c.Key.Routable(now) {
			if at := c.Key.RecoveryAt(); at > now && (retryAt == 0 || at < retryAt) {
				retryAt = at
			}
			continue
		}
		if t.ws != nil && !t.ws.eligible(c) {
			wsRejected = true
			continue
		}
		c.Target = l.Protocol
		if !slices.Contains(c.Protocols, l.Protocol) {
			c.Target = c.Protocols[0]
		}
		pool = append(pool, c)
	}
	switch {
	case len(pool) > 0:
		t.affinity = route.AffinityKey(client.ID, t.affinity)
		return pool, nil
	case !allowed && len(route.Pool) > 0:
		return nil, failure(403, "route_access_denied", "调用方密钥无权使用此模型的渠道或密钥")
	case !supported && allowed:
		return nil, failure(400, "protocol_not_supported", "此模型没有支持当前协议的渠道")
	case t.ws != nil && t.ws.upstream != nil:
		return nil, failure(400, "websocket_route_changed", "当前连接的模型、渠道或凭据已不可用，请重新连接")
	case wsRejected:
		return nil, failure(400, "websocket_not_supported", "该模型没有启用原生 Responses WebSocket 透传的渠道")
	default:
		unavailable := failure(503, "model_credentials_unavailable", "该模型当前没有可用的上游凭据")
		if retryAt > 0 {
			unavailable.retryAfter = time.Until(time.UnixMilli(retryAt))
		}
		return nil, unavailable
	}
}

func (t *proxyTurn) route(ctx context.Context, pool []routing.Candidate) *proxyFailure {
	s, l := t.server, &t.log
	cooling := s.routing.Cooldowns()
	now := time.Now().UnixMilli()
	blocked := make(map[string]bool)
	regular := make([]routing.Candidate, 0, len(pool))
	for _, c := range pool {
		cooldown, _ := routing.EffectiveCooldown(cooling, now, c.Channel.ID, c.Key.ID, c.Upstream)
		if cooldown.Blocked(now) {
			blocked[c.ID()] = true
			continue
		}
		regular = append(regular, c)
	}
	if len(pool) == 1 {
		started := time.Now()
		if result := s.keyPolicy.WaitForSuccess(ctx, pool[0].Key.ID, config.Milliseconds("KEY_OUTCOME_WAIT_MS", 150)); result != "" {
			s.telemetry.KeyOutcomeWait(result, time.Since(started))
		}
	}
	if len(blocked) == 0 {
		regular = pool
	} else {
		s.routing.Schedule(pool, l.Protocol, l.Stream, "", nil)
	}
	version := s.routing.Schedule(regular, l.Protocol, l.Stream, t.affinity, nil)
	t.trace = s.routing.StartTrace(regular, l)
	markCooldown := func(c routing.Candidate) {
		s.telemetry.CooldownSkipped(c.Channel.Name)
		t.trace.Attempt(c, "cooldown")
	}
	for _, c := range pool {
		if blocked[c.ID()] {
			markCooldown(c)
		}
	}
	budget := max(1, config.Int("MAX_ATTEMPTS", 2))
	var last, localFailure *proxyFailure
	var pendingQuota *proxyFailure
	lastAttemptIndex := -1
	try := func(candidates []routing.Candidate, fallback bool) (*proxyFailure, bool) {
		for i, c := range candidates {
			if ctx.Err() != nil {
				return t.interruption(ctx), true
			}
			permit := s.routing.AcquireCooldown(c, fallback)
			if permit == nil {
				blocked[c.ID()] = true
				markCooldown(c)
				continue
			}
			a := requestlog.Attempt{ChannelID: c.Channel.ID, ChannelName: c.Channel.Name, ChannelKeyID: c.Key.ID, ChannelKeyName: c.Key.Name, UpstreamModel: c.Upstream, UpstreamProtocol: c.Target}
			if last != nil {
				a.FailoverReason = last.code
			}
			canFailOver := budget > 1 && (i+1 < len(candidates) || !fallback && len(blocked) > 0)
			f := t.attempt(ctx, c, &a, permit, canFailOver)
			l.Attempts = append(l.Attempts, a)
			if !a.Skipped {
				s.routing.RecordAffinity(t.affinity, version, c, f == nil && a.ErrorCode == "")
			}
			if f == nil {
				return nil, true
			}
			if a.Skipped {
				t.trace.Attempt(c, a.SkipReason)
				if f.code == "quota_settlement_pending" {
					pendingQuota = f
					continue
				}
				if localFailure == nil || f.retryAfter > 0 && (localFailure.retryAfter == 0 || f.retryAfter < localFailure.retryAfter) {
					localFailure = f
				}
				continue
			}
			budget--
			if !f.retry || budget == 0 || t.committed || t.ws != nil {
				return t.replayChatError(ctx, f, len(l.Attempts)-1), true
			}
			last, lastAttemptIndex = f, len(l.Attempts)-1
		}
		return nil, false
	}
	if f, done := try(regular, false); done {
		return f
	}
	if len(blocked) > 0 {
		fallback := make([]routing.Candidate, 0, len(blocked))
		for _, c := range pool {
			if blocked[c.ID()] {
				fallback = append(fallback, c)
			}
		}
		t.trace.SetCooldownFallback(fallback)
		if f, done := try(fallback, true); done {
			return f
		}
	}
	if last != nil {
		return t.replayChatError(ctx, last, lastAttemptIndex)
	}
	if pendingQuota != nil {
		return pendingQuota
	}
	if localFailure != nil {
		return localFailure
	}
	return failure(503, "no_candidate", "没有可用的上游渠道")
}

func (t *proxyTurn) attempt(ctx context.Context, c routing.Candidate, a *requestlog.Attempt, permit *routing.CooldownPermit, canFailOver bool) *proxyFailure {
	defer permit.Release()
	s, l := t.server, &t.log
	readRelease := s.keyPolicy.AcquireCandidate(c.Key.ID)
	if readRelease == nil {
		a.Skipped, a.SkipReason = true, "key_pending_outcome"
		return failure(503, "model_credentials_unavailable", "上游凭据状态正在更新")
	}
	defer readRelease()
	if c.Key.State != "AUTO_TEMPORARY" {
		available, err := s.keyPolicy.Available(ctx, c.Channel.ID, c.Key)
		if err != nil {
			if ctx.Err() != nil {
				return t.interruption(ctx)
			}
			return storageFailure(err)
		}
		if !available {
			a.Skipped, a.SkipReason = true, "key_disabled"
			return failure(503, "model_credentials_unavailable", "当前凭据已不可用")
		}
	}
	body, stream := t.body, l.Stream
	var forwarding requestlog.Forwarding
	req, f := t.prepare(ctx, c, body, stream, &forwarding)
	if f != nil {
		if f.code == "protocol_conversion_unsupported" {
			s.telemetry.ProtocolConversionFailed(l.Protocol, c.Target, "unsupported_field")
		}
		if f.retry {
			a.Skipped = true
			a.SkipReason = f.code
		}
		return f
	}
	req.Header.Set("traceparent", t.traceparent)
	price, err := s.logs.ResolvePrice(ctx, c.Channel.ID, c.Upstream, l.Alias)
	if err != nil {
		if ctx.Err() == nil {
			s.telemetry.SettlementFailed("pricing")
		}
		return storageFailure(err)
	}
	release, reason, after := s.routing.Admit(c.Key.ID, c.Channel.ID, c.Upstream, c.Key.RateLimit)
	if release == nil {
		a.Skipped = true
		a.SkipReason = "key_rate_limit_rpm"
		metricReason := "requests_per_minute"
		if reason == "concurrency_limit_exceeded" {
			a.SkipReason = "key_rate_limit_concurrency"
			metricReason = "concurrency"
		}
		s.telemetry.KeyRateLimitSkipped(c.Channel.Name, metricReason)
		return &proxyFailure{status: 429, code: "upstream_key_rate_limit_exceeded", message: "上游密钥已达到限流阈值", retryAfter: time.Duration(after) * time.Second}
	}
	defer release()
	if c.Key.State == "AUTO_TEMPORARY" {
		if ctx.Err() != nil {
			return t.interruption(ctx)
		}
		// A candidate can share its credential snapshot with other routes.
		// Keep probe ownership local to this attempt.
		key := *c.Key
		claimCtx, cancelClaim := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
		ok, err := s.keyPolicy.LeaseProbe(claimCtx, c.Channel.ID, &key)
		cancelClaim()
		if err != nil {
			return storageFailure(err)
		}
		if !ok {
			a.Skipped = true
			a.SkipReason = "key_probe_busy"
			return failure(503, "model_credentials_unavailable", "当前凭据正在探测")
		}
		c.Key = &key
		defer func() {
			cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer cancel()
			if err := s.keyPolicy.ReleaseProbe(cleanup, c.Channel.ID, key); err != nil {
				log.Printf("release key probe: %v", err)
			}
		}()
		if ctx.Err() != nil {
			return t.interruption(ctx)
		}
	}
	lease, err := s.usage.Reserve(ctx, c.Key.ID, true)
	if err != nil {
		if ctx.Err() != nil {
			return t.interruption(ctx)
		}
		if errors.Is(err, usage.ErrSettlementPending) {
			a.Skipped, a.SkipReason = true, "key_quota_settlement_pending"
			return failure(503, "quota_settlement_pending", "用量结算正在恢复，请稍后重试")
		}
		return storageFailure(err)
	}
	if lease.Blocked {
		a.Skipped = true
		reason := map[string]string{"daily_token_quota_exceeded": "daily_tokens", "daily_cost_quota_exceeded": "daily_usd", "daily_request_quota_exceeded": "daily_requests"}[lease.Reason]
		s.telemetry.KeyRateLimitSkipped(c.Channel.Name, reason)
		a.SkipReason = map[string]string{"daily_token_quota_exceeded": "key_rate_limit_daily_tokens", "daily_cost_quota_exceeded": "key_rate_limit_daily_usd", "daily_request_quota_exceeded": "key_rate_limit_daily_requests"}[lease.Reason]
		return &proxyFailure{status: 429, code: "upstream_key_rate_limit_exceeded", message: "上游密钥今日额度已用尽", retryAfter: max(time.Second, time.Until(lease.ResetAt))}
	}
	l.ChannelID, l.ChannelName, l.ChannelKeyID, l.ChannelKeyName = c.Channel.ID, c.Channel.Name, c.Key.ID, c.Key.Name
	l.UpstreamModel, l.UpstreamProtocol, l.Price = c.Upstream, c.Target, price
	l.FailureStage = "upstream"
	l.UpstreamErrorBody = ""
	l.UpstreamErrorCode = ""
	previousUsage := l.Usage
	l.Usage = protocol.Usage{}
	l.UsageKnown = false
	l.FirstTokenMs = 0
	t.trace.Attempt(c, "")
	if l.Protocol != c.Target {
		s.telemetry.ProtocolConversion(l.Protocol, c.Target)
	}
	if t.priorChannel != "" {
		s.telemetry.UpstreamRetry(t.priorChannel, c.Channel.Name, t.retryReason)
	}
	started := time.Now()
	s.admin.ProvidersChanged()
	terminal := streamTerminal{started: started, cooldown: permit}
	modelRewritten := l.Alias != c.Upstream
	a.Forwarding, a.ModelRewritten = &forwarding, &modelRewritten
	switch {
	case t.ws != nil:
		a.ForwardingMode = "websocket"
	case c.Channel.RequestPassthrough:
		a.ForwardingMode = "passthrough"
	case l.Protocol != c.Target:
		a.ForwardingMode = "conversion"
	default:
		a.ForwardingMode = "standard"
	}
	if t.ws != nil {
		f = t.exchange(ctx, req, c, a, &terminal)
	} else {
		f = t.forward(ctx, req, c, a, &terminal, canFailOver)
	}
	a.ElapsedMs = time.Since(started).Milliseconds()
	a.Committed = t.committed
	if a.StatusCode == 0 {
		a.StatusCode = l.StatusCode
	}
	retryAfter := terminal.retryAfter
	if f != nil {
		a.ErrorCode, a.ErrorMessage, a.Retryable = f.code, f.message, f.retry
		if a.StatusCode == 0 {
			a.StatusCode = f.status
		}
		a.UpstreamErrorCode = l.UpstreamErrorCode
		retryAfter = max(retryAfter, f.retryAfter)
	}
	a.Billing = l.BillAttempt(f == nil && a.ErrorCode == "")
	if lease.KeyID != "" {
		charge := usage.Charge{Lease: lease, Tokens: l.AccountedTokens()}
		if a.Billing.CostUSD != nil {
			charge.Cost = *a.Billing.CostUSD
		}
		t.upstreamCharges = append(t.upstreamCharges, charge)
	}
	l.Usage = requestlog.AddUsage(previousUsage, l.Usage)
	l.UsageKnown = l.Usage.Fields != 0
	cleanup, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	ruleBody := l.UpstreamErrorBody
	if terminal.ruleBody != "" {
		ruleBody = terminal.ruleBody
	}
	if err = s.keyPolicy.FinishOutcome(cleanup, c, a, ruleBody, l.RequestID, readRelease, terminal.requestAction...); err != nil {
		log.Printf("record key outcome: %v", err)
	}
	cooldown := *a
	switch {
	case terminal.pseudo400:
		// Keep the vendor status for logs and classify the overload as a server failure.
		cooldown.UpstreamErrorStatusCode = http.StatusInternalServerError
	case terminal.shapeRefused:
		cooldown.Retryable = false
	case a.ErrorCode == "chat_failed":
		cooldown.Retryable = terminal.chatRetryable
	case terminal.incompleteCompletion,
		forwarding.Transport == "http" && c.Target == protocol.Responses && f == nil && (a.ErrorCode == "responses_failed" || a.ErrorCode == "responses_incomplete"):
		// A complete JSON response or completion event establishes upstream health.
		cooldown.ErrorCode = ""
	case f == nil && a.ErrorCode == "responses_incomplete":
		// A standalone incomplete event does not establish successful stream completion.
		cooldown.ErrorCode = "stream_interrupted"
	case f == nil && a.ErrorCode == "responses_failed" && cooldown.UpstreamErrorStatusCode == 0:
		cooldown.UpstreamErrorStatusCode = http.StatusOK
	}
	if reason := permit.Finish(cooldown, retryAfter); reason != "" {
		s.telemetry.CooldownStarted(c.Channel.Name, reason)
	}
	if f == nil {
		s.telemetry.UpstreamAttempt(c.Channel.Name, a.ErrorCode)
		l.ErrorCode = a.ErrorCode
	} else {
		code := f.code
		if f.streamError {
			code = "upstream_stream_error"
		}
		t.priorChannel, t.retryReason = c.Channel.Name, code
		switch code {
		case "protocol_conversion_failed", "protocol_conversion_unsupported":
			s.telemetry.ProtocolConversionFailed(l.Protocol, c.Target, "unsupported_field")
		case "client_cancelled", "client_disconnect":
		default:
			s.telemetry.UpstreamAttempt(c.Channel.Name, code)
		}
	}
	if f != nil {
		f.retry = a.Retryable && !t.committed
	}
	s.notifications.Observe(*a)
	t.trace.EndAttempt(c, *a)
	return f
}

func (t *proxyTurn) recordFirstToken(c routing.Candidate, a *requestlog.Attempt, terminal *streamTerminal) {
	if t.log.FirstTokenMs != 0 {
		return
	}
	now := time.Now()
	t.log.FirstTokenMs = max(1, now.UnixMilli()-t.log.CreatedAt)
	elapsed := now.Sub(terminal.started).Milliseconds()
	a.FirstTokenMs = max(1, elapsed)
	t.server.telemetry.FirstToken(t.log.Alias, c.Channel.Name, t.log.FirstTokenMs)
	t.trace.FirstToken(t.log.FirstTokenMs, a.FirstTokenMs)
	if terminal.cooldown.RecordFirstToken(elapsed) {
		t.server.telemetry.CooldownStarted(c.Channel.Name, "ttft_slow")
	}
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
func (t *proxyTurn) reportUpstream(status int, body []byte, retryAfter time.Duration, terminal *streamTerminal, upstreamProtocol string) *proxyFailure {
	envelope, _ := httpapi.DecodeObject(body)
	if status == http.StatusTooManyRequests && retryAfter < 0 {
		retryAfter = rateLimitRetryDelay(envelope)
	}
	terminal.pseudo400 = upstreamPseudo400(status, envelope, body)
	terminal.shapeRefused = !terminal.pseudo400 && protocol.ShapeRefusal(status, body)
	code := upstreamErrorField(envelope, "code")
	if code == "" {
		code = upstreamErrorField(envelope, "type")
	}
	if code == "" {
		code = upstreamErrorField(envelope, "status")
	}
	t.log.UpstreamErrorCode = code
	t.log.UpstreamErrorBody = requestlog.Clip(string(body), 8192)
	retry := terminal.pseudo400 || terminal.shapeRefused || status >= 500 || status == 401 || status == 403 || status == 404 || status == 429
	native := !terminal.pseudo400 && isNativeUpstreamError(upstreamProtocol, t.log.Protocol, envelope)
	f := &proxyFailure{
		status: upstreamFailureStatus(status, terminal.pseudo400, native), code: "upstream_error",
		message: upstreamFailureMessage(status, terminal.pseudo400), retry: retry,
	}
	if retry {
		f.retryAfter = max(0, retryAfter)
	}
	if native {
		f.nativeErrorBody = body
	}
	return f
}

func upstreamFailureStatus(status int, pseudo400, native bool) int {
	if pseudo400 {
		return http.StatusBadGateway
	}
	if native {
		return status
	}
	switch status {
	case http.StatusBadRequest, http.StatusNotFound, http.StatusUnprocessableEntity, http.StatusTooManyRequests:
		return status
	default:
		return http.StatusBadGateway
	}
}

func upstreamFailureMessage(status int, pseudo400 bool) string {
	switch {
	case pseudo400 || status >= 500:
		return "上游服务不可用"
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return "上游凭据无效或无权访问"
	case status == http.StatusTooManyRequests:
		return "上游限流"
	default:
		return "上游返回错误 " + strconv.Itoa(status)
	}
}

func isNativeUpstreamError(upstreamProtocol, downstreamProtocol string, envelope fields) bool {
	detail, ok := envelope["error"].(fields)
	if !ok {
		return false
	}
	switch upstreamProtocol {
	case protocol.Messages:
		return upstreamProtocol == downstreamProtocol && errorText(envelope["type"]) == "error" &&
			errorText(detail["type"]) != "" && errorText(detail["message"]) != ""
	case protocol.Gemini:
		_, err := strconv.ParseInt(errorText(detail["code"]), 10, 32)
		return err == nil && errorText(detail["message"]) != ""
	default:
		return false
	}
}
