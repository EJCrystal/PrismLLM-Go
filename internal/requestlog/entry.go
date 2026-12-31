package requestlog

import (
	"context"
	"database/sql"
	"encoding/json"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

// Entry is persisted in the usage journal before insertion. Keep its JSON fields
// compatible with usage-v1 so an interrupted write can be replayed after upgrades.
type Entry struct {
	RequestID, TraceID, ClientKeyID, ClientKeyName, ClientIP, ClientUserAgent   string
	Alias, ChannelID, ChannelName, ChannelKeyID, ChannelKeyName                 string
	UpstreamModel, Protocol, UpstreamProtocol, ReasoningEffort, ReasoningMode   string
	ErrorCode, FailureStage, ErrorMessage, UpstreamErrorCode, UpstreamErrorBody string
	Usage                                                                       protocol.Usage
	UsageKnown, Stream, PartialCost                                             bool
	StatusCode                                                                  int
	FirstTokenMs, TotalMs, CreatedAt                                            int64
	Body                                                                        []byte
	BodySize                                                                    *int
	Truncated                                                                   bool
	Attempts                                                                    []Attempt
	Price                                                                       *Price
	Cost                                                                        string
}

// Clip removes invalid database text and truncates on a UTF-8 boundary by byte count.
func Clip(v string, limit int) string {
	v = strings.ToValidUTF8(strings.ReplaceAll(v, "\x00", ""), "�")
	if len(v) <= limit {
		return v
	}
	v = v[:limit]
	for len(v) > 0 && !utf8.ValidString(v) {
		v = v[:len(v)-1]
	}
	return v
}

var logSecret = regexp.MustCompile(`(?i)(bearer\s+|(?:api[_-]?key|authorization|password|access[_-]?token)["'\s:=]+|(?:sk-|AIza))[a-z0-9._/+=~-]+`)

// ScrubError limits upstream error text and hides recognized credentials.
func ScrubError(v string) string {
	return logSecret.ReplaceAllString(Clip(v, 8192), "$1***")
}

// Prepare calculates the final charge and applies the body capture policy before journaling.
func (s *Service) Prepare(ctx context.Context, l *Entry) {
	if l.CreatedAt == 0 {
		l.CreatedAt = time.Now().UnixMilli()
	}
	if l.RequestID == "" {
		l.RequestID = store.NewID()
	}
	l.ErrorMessage = ScrubError(l.ErrorMessage)
	l.UpstreamErrorBody = ScrubError(l.UpstreamErrorBody)
	l.UpstreamErrorCode = ScrubError(l.UpstreamErrorCode)
	if l.Attempts == nil {
		l.Attempts = []Attempt{}
	}
	n := 0
	for i := range l.Attempts {
		a := &l.Attempts[i]
		a.ErrorMessage = ScrubError(a.ErrorMessage)
		a.UpstreamErrorCode = ScrubError(a.UpstreamErrorCode)
		if a.Skipped {
			continue
		}
		n++
		a.Index = n
		if n > 1 {
			a.FailoverFromIndex = n - 1
		}
	}
	if cost, partial, observed := TotalAttemptCost(l.Attempts); observed {
		l.Cost, l.PartialCost = cost, partial
	} else if l.Price != nil {
		l.Cost = l.Price.Charge(*l)
	}
	if l.Body == nil {
		return
	}
	size := len(l.Body)
	l.BodySize = &size
	// Fail closed on a settings read error. Never journal uncaptured bytes.
	settings, err := s.RetentionPolicy(ctx)
	if err != nil || !settings.BodyEnabled {
		l.Body = nil
		return
	}
	limit := settings.BodyLimit * 1024
	l.Truncated = size > limit
	if l.Truncated {
		l.Body = []byte(Clip(string(l.Body), limit))
	}
}

// Insert writes the request, captured body and attempts in the caller’s transaction.
func (l Entry) Insert(ctx context.Context, tx *sql.Tx) (int64, error) {
	u, fields := l.Usage, l.usageFields()
	rate := Price{Mode: "token", Tiers: []priceTier{}}
	if l.Cost != "" {
		rate.Currency = "USD"
	}
	if l.Price != nil && l.Cost != "" {
		rate = *l.Price
		switch rate.Mode {
		case "per_request":
			rate.priceRates = priceRates{}
		case "token":
			if rate.Cached == nil {
				rate.Cached = &rate.Input
			}
			if rate.Write == nil {
				rate.Write = &rate.Input
			}
			rate.PerRequest = nil
		default:
			rate.Cached, rate.Write, rate.PerRequest = nil, nil, nil
		}
	}
	tiers, err := json.Marshal(rate.Tiers)
	if err != nil {
		return 0, err
	}
	attempts, err := json.Marshal(l.Attempts)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, a := range l.Attempts {
		if !a.Skipped {
			n++
		}
	}
	var id int64
	err = tx.QueryRowContext(ctx, `insert into request_logs (
        request_id,trace_id,client_key_id,client_key_name,client_ip,client_user_agent,
        alias,channel_id,channel_name,channel_key_id,channel_key_name,upstream_model,
        protocol,upstream_protocol,stream,status_code,first_token_ms,total_ms,
        input_tokens,output_tokens,cached_tokens,cached_write_tokens,reasoning_tokens,total_tokens,
        reasoning_effort,usage_known,cost_amount,cost_currency,input_price_per_million,output_price_per_million,
        cached_input_price_per_million,cached_input_write_price_per_million,pricing_mode,per_request_price,price_tiers_json,
        error_code,failure_stage,error_message,upstream_error_code,upstream_error_body,created_at,
        upstream_attempts,attempts_json,request_body_size_bytes,request_body_captured,request_body_truncated,reasoning_mode,partial_cost,health_indexed
    ) values (
        $1,$2,$3,$4,$5,$6, $7,$8,$9,$10,$11,$12, $13,$14,$15,$16,$17,$18,
        $19,$20,$21,$22,$23,$24, $25,$26,$27,$28,$29,$30, $31,$32,$33,$34,$35,
        $36,$37,$38,$39,$40,$41, $42,$43,$44,$45,$46,$47,$48,true
    ) returning id`,
		Clip(l.RequestID, 64), store.Nullable(Clip(l.TraceID, 32)), store.Nullable(l.ClientKeyID), store.Nullable(l.ClientKeyName), store.Nullable(Clip(l.ClientIP, 64)), store.Nullable(Clip(l.ClientUserAgent, 300)),
		Clip(l.Alias, 100), store.Nullable(l.ChannelID), store.Nullable(l.ChannelName), store.Nullable(l.ChannelKeyID), store.Nullable(l.ChannelKeyName), store.Nullable(Clip(l.UpstreamModel, 200)),
		l.Protocol, store.Nullable(l.UpstreamProtocol), l.Stream, l.StatusCode, store.Nullable(l.FirstTokenMs), l.TotalMs,
		tokenValue(fields, protocol.UsageInput, u.Input), tokenValue(fields, protocol.UsageOutput, u.Output),
		tokenValue(fields, protocol.UsageCached, u.Cached), tokenValue(fields, protocol.UsageCacheWrite, u.CacheWrite),
		tokenValue(fields, protocol.UsageReasoning, u.Reasoning), tokenValue(fields, protocol.UsageTotal, u.Total),
		store.Nullable(Clip(l.ReasoningEffort, 40)), l.UsageKnown, store.Nullable(l.Cost), store.Nullable(rate.Currency), store.Nullable(rate.Input), store.Nullable(rate.Output),
		rate.Cached, rate.Write, rate.Mode, rate.PerRequest, string(tiers),
		store.Nullable(Clip(l.ErrorCode, 100)), store.Nullable(Clip(l.FailureStage, 20)), store.Nullable(l.ErrorMessage), store.Nullable(Clip(l.UpstreamErrorCode, 200)), store.Nullable(l.UpstreamErrorBody), l.CreatedAt,
		n, string(attempts), l.BodySize, l.Body != nil, l.Truncated, store.Nullable(Clip(l.ReasoningMode, 24)), l.PartialCost).Scan(&id)
	if err != nil {
		return 0, err
	}
	if l.Body != nil {
		gz, err := compressBody(l.Body)
		if err != nil {
			return 0, err
		}
		_, err = tx.ExecContext(ctx, "insert into request_log_bodies(log_id,body_gzip) values ($1,$2)", id, gz)
		if err != nil {
			return 0, err
		}
	}
	return id, IndexAttempts(ctx, tx, id, l.CreatedAt, l.Stream, tokenValue(fields, protocol.UsageOutput, u.Output), l.Attempts)
}
