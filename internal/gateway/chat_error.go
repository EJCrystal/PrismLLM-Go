package gateway

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
)

// Chat error envelopes arrive in successful HTTP responses. The embedded status
// is used for diagnostics and cooldown; credential rules see the HTTP status.
func chatErrorStatus(errorObject fields) int {
	for _, field := range []string{"status", "status_code", "code"} {
		status, _ := strconv.Atoi(errorText(errorObject[field]))
		if status >= 400 && status <= 599 {
			return status
		}
	}
	switch strings.ToLower(errorText(errorObject["code"])) {
	case "rate_limit_exceeded", "rate_limit_error", "insufficient_quota":
		return http.StatusTooManyRequests
	case "invalid_api_key":
		return http.StatusUnauthorized
	case "model_not_found":
		return http.StatusNotFound
	}
	switch strings.ToLower(errorText(errorObject["type"])) {
	case "invalid_request_error", "client_error":
		return http.StatusBadRequest
	case "authentication_error":
		return http.StatusUnauthorized
	case "permission_error":
		return http.StatusForbidden
	case "rate_limit_error", "rate_limit_exceeded":
		return http.StatusTooManyRequests
	default:
		return http.StatusInternalServerError
	}
}

func errorText(value any) string {
	switch v := value.(type) {
	case string:
		return strings.TrimSpace(v)
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	default:
		return ""
	}
}

func upstreamErrorField(envelope fields, name string) string {
	detail, _ := envelope["error"].(fields)
	if value := errorText(detail[name]); value != "" {
		return value
	}
	return errorText(envelope[name])
}

// Upstream relays sometimes use HTTP 400 to report a provider outage.
func upstreamPseudo400(status int, envelope fields, body []byte) bool {
	if status != http.StatusBadRequest {
		return false
	}
	field := func(name string) string {
		return strings.ToLower(upstreamErrorField(envelope, name))
	}
	for _, value := range []string{field("code"), field("type")} {
		switch value {
		case "upstream_error", "one_api_error", "new_api_error", "channel_error", "no_available_channel",
			"upstream_unavailable", "all_channels_failed", "all_upstreams_failed", "provider_error", "upstream_timeout":
			return true
		}
	}
	switch field("type") {
	case "invalid_request_error", "client_error":
		return false
	}
	switch field("status") {
	case "invalid_argument", "failed_precondition", "out_of_range":
		return false
	}
	message := field("message")
	if message == "" {
		message = strings.ToLower(errorText(envelope["detail"]))
	}
	if _, hasError := envelope["error"]; !hasError {
		_, hasMessage := envelope["message"]
		_, hasDetail := envelope["detail"]
		if !hasMessage && !hasDetail {
			message = strings.ToLower(string(body))
		}
	}
	for _, marker := range []string{"模型请求失败", "请稍后重试或更换模型", "无可用渠道", "all upstream channels failed",
		"all channels failed", "upstream error", "no channel available", "no available upstream"} {
		if strings.Contains(message, marker) {
			return true
		}
	}
	return false
}

func (t *proxyTurn) chatError(ctx context.Context, c routing.Candidate, a *requestlog.Attempt, terminal *streamTerminal, envelope fields, raw []byte, retryAfter time.Duration, canFailOver bool) (*proxyFailure, bool) {
	if a.ErrorCode == "chat_failed" {
		return nil, false
	}
	detail, _ := envelope["error"].(fields)
	status := chatErrorStatus(detail)
	code := errorText(detail["code"])
	if code == "" {
		code = errorText(detail["type"])
	}
	if code == "" {
		code = errorText(detail["status"])
	}
	diagnostic, _ := json.Marshal(fields{"error": envelope["error"]})
	t.log.UpstreamErrorBody = requestlog.Clip(string(diagnostic), 8192)
	t.log.UpstreamErrorCode, a.UpstreamErrorCode = code, code
	a.UpstreamErrorStatusCode = status
	terminal.ruleBody = requestlog.Clip(string(raw), 8192)
	terminal.pseudo400 = upstreamPseudo400(status, fields{"error": detail}, diagnostic)
	terminal.shapeRefused = !terminal.pseudo400 && protocol.ShapeRefusal(status, diagnostic)
	terminal.chatRetryable = terminal.pseudo400 || terminal.shapeRefused || status >= 500 || status == 401 || status == 403 || status == 404 || status == 429
	if retryAfter < 0 && status == http.StatusTooManyRequests {
		retryAfter = rateLimitRetryDelay(fields{"error": detail})
	}
	if terminal.chatRetryable {
		terminal.retryAfter = max(0, retryAfter)
	}
	mapped, message := upstreamFailureStatus(status, terminal.pseudo400, false), upstreamFailureMessage(status, terminal.pseudo400)
	action := ""
	if !t.committed {
		var err error
		action, err = t.server.keyPolicy.RequestAction(ctx, c, a.StatusCode, code, terminal.ruleBody)
		if err != nil && ctx.Err() == nil {
			log.Printf("resolve Chat key rule: %v", err)
		}
		terminal.requestAction = []string{action}
	}
	terminal.chatRetryable = action == "FAILOVER" || terminal.chatRetryable && action != "FAIL_FAST"
	convertedJSON := !t.log.Stream && t.log.Protocol != protocol.Chat
	if !t.committed && (convertedJSON || action == "FAILOVER" || canFailOver && terminal.chatRetryable) {
		return &proxyFailure{status: mapped, code: "upstream_error", message: message, retry: terminal.chatRetryable, retryAfter: terminal.retryAfter}, !convertedJSON && action != "FAILOVER" && t.log.Protocol == protocol.Chat
	}
	a.ErrorCode, a.ErrorMessage, t.log.ErrorMessage = "chat_failed", message, message
	return nil, false
}

// replayChatError delivers an earlier native envelope if all later candidates
// were skipped locally. A later upstream error always replaces the envelope.
func (t *proxyTurn) replayChatError(ctx context.Context, f *proxyFailure, attemptIndex int) *proxyFailure {
	if f.chatReplay == nil || attemptIndex < 0 || ctx.Err() != nil || t.committed {
		return f
	}
	a := &t.log.Attempts[attemptIndex]
	replay := f.chatReplay
	if t.log.Stream {
		replay = append([]byte(": connected\n"), replay...)
	}
	if failure := t.writeResponse(replay, a.StatusCode, t.log.Stream); failure != nil {
		return failure
	}
	a.Committed, a.Retryable, a.ErrorCode = true, false, "chat_failed"
	t.log.ErrorCode, t.log.ErrorMessage = a.ErrorCode, f.message
	t.trace.ReplayChatAttempt(*a)
	return nil
}
