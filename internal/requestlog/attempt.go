package requestlog

import (
	"context"
	"database/sql"

	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

// Attempt records the outcome of one upstream candidate, including skips.
type Attempt struct {
	Index                   int             `json:"index"`
	ChannelID               string          `json:"channelId,omitempty"`
	ChannelName             string          `json:"channelName,omitempty"`
	ChannelKeyID            string          `json:"channelKeyId,omitempty"`
	ChannelKeyName          string          `json:"channelKeyName,omitempty"`
	UpstreamModel           string          `json:"upstreamModel,omitempty"`
	UpstreamReportedModel   string          `json:"upstreamReportedModel,omitempty"`
	UpstreamProtocol        string          `json:"upstreamProtocol,omitempty"`
	StatusCode              int             `json:"statusCode,omitempty"`
	UpstreamErrorStatusCode int             `json:"upstreamErrorStatusCode,omitempty"`
	ErrorCode               string          `json:"errorCode,omitempty"`
	UpstreamErrorCode       string          `json:"upstreamErrorCode,omitempty"`
	ErrorMessage            string          `json:"errorMessage,omitempty"`
	ElapsedMs               int64           `json:"elapsedMs"`
	FirstTokenMs            int64           `json:"firstTokenMs,omitempty"`
	Committed               bool            `json:"committed"`
	Retryable               bool            `json:"retryable"`
	Skipped                 bool            `json:"skipped"`
	SkipReason              string          `json:"skipReason,omitempty"`
	FailoverFromIndex       int             `json:"failoverFromIndex,omitempty"`
	ForwardingMode          string          `json:"forwardingMode,omitempty"`
	ModelRewritten          *bool           `json:"modelRewritten,omitempty"`
	Forwarding              *Forwarding     `json:"forwarding,omitempty"`
	Billing                 *AttemptBilling `json:"billing,omitempty"`
	OutputLimitReached      bool            `json:"outputLimitReached,omitempty"`
	FailoverReason          string          `json:"failoverReason,omitempty"`
}

// Forwarding describes the prepared upstream request without exposing its data.
type Forwarding struct {
	Transport           string `json:"transport"`
	QueryHandling       string `json:"queryHandling"`
	BodyHandling        string `json:"bodyHandling"`
	ForwardedHeaders    *int   `json:"forwardedHeaders,omitempty"`
	FilteredHeaders     *int   `json:"filteredHeaders,omitempty"`
	SystemPromptApplied *bool  `json:"systemPromptApplied,omitempty"`
	OverridesConfigured *bool  `json:"overridesConfigured,omitempty"`
}

// Status prefers the upstream status over the response sent to the client.
func (a Attempt) Status() int {
	if a.UpstreamErrorStatusCode != 0 {
		return a.UpstreamErrorStatusCode
	}
	return a.StatusCode
}

// Outcome classifies the attempt for health metrics and notifications.
func (a Attempt) Outcome() string {
	switch a.ErrorCode {
	case "client_cancelled", "client_disconnect", "responses_cancelled",
		"protocol_conversion_failed", "protocol_conversion_unsupported", "quota_settlement_pending",
		"key_rate_limit_exceeded", "upstream_key_rate_limit_exceeded",
		"daily_request_quota_exceeded", "daily_token_quota_exceeded", "daily_cost_quota_exceeded":
		return "EXCLUDED"
	}
	status := a.Status()
	if a.Skipped || ((status == 400 || status == 422) && !a.Retryable) {
		return "EXCLUDED"
	}
	completedSocket := status == 101 && a.ForwardingMode == "websocket" && a.Committed && a.UpstreamErrorStatusCode == 0
	if a.UpstreamErrorCode != "" || !completedSocket && (status < 200 || status >= 300) {
		return "FAILURE"
	}
	switch {
	case a.ErrorCode == "":
		return "SUCCESS"
	case a.ErrorCode == "responses_incomplete" && a.OutputLimitReached:
		return "EXCLUDED"
	}
	return "FAILURE"
}

// IndexAttempts populates the health index for new and historical requests.
func IndexAttempts(ctx context.Context, tx *sql.Tx, id, createdAt int64, stream, output any, attempts []Attempt) error {
	last := -1
	for i, a := range attempts {
		if !a.Skipped {
			last = i
		}
	}
	ordinal := 0
	for i, a := range attempts {
		if a.Skipped {
			continue
		}
		ordinal++
		if a.ChannelID == "" {
			continue
		}
		code := a.UpstreamErrorCode
		if code == "" {
			code = a.ErrorCode
		}
		var tokens any
		if a.Billing != nil {
			tokens = a.Billing.OutputTokens
		} else if i == last {
			tokens = output
		}
		_, err := tx.ExecContext(ctx, `insert into request_attempts(log_id,attempt_index,channel_id,channel_key_id,
            upstream_model,upstream_protocol,stream,outcome,error_code,status_code,first_token_ms,elapsed_ms,output_tokens,created_at,output_tokens_per_attempt)
            values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) on conflict do nothing`,
			id, ordinal, Clip(a.ChannelID, 36), store.Nullable(Clip(a.ChannelKeyID, 36)), store.Nullable(Clip(a.UpstreamModel, 200)),
			store.Nullable(Clip(a.UpstreamProtocol, 40)), stream, a.Outcome(), store.Nullable(Clip(code, 8192)), store.Nullable(a.Status()), store.Nullable(a.FirstTokenMs), a.ElapsedMs, tokens, createdAt, a.Billing != nil)
		if err != nil {
			return err
		}
	}
	return nil
}
