package gateway

import (
	"bytes"
	"compress/gzip"
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
)

type requestLog struct {
	RequestID, TraceID, ClientKeyID, ClientKeyName, ClientIP, ClientUserAgent   string
	Alias, ChannelID, ChannelName, ChannelKeyID, ChannelKeyName                 string
	UpstreamModel, Protocol, UpstreamProtocol, ReasoningEffort                  string
	ErrorCode, FailureStage, ErrorMessage, UpstreamErrorCode, UpstreamErrorBody string
	Usage                                                                       protocol.Usage
	UsageKnown, Stream                                                          bool
	StatusCode                                                                  int
	FirstTokenMs, TotalMs, CreatedAt                                            int64
	Body                                                                        []byte
	BodySize                                                                    *int
	Truncated                                                                   bool
	Attempts                                                                    []logAttempt
	Price                                                                       *modelPrice
	Cost                                                                        string
}

type logAttempt struct {
	Index                   int    `json:"index"`
	ChannelID               string `json:"channelId,omitempty"`
	ChannelName             string `json:"channelName,omitempty"`
	ChannelKeyID            string `json:"channelKeyId,omitempty"`
	ChannelKeyName          string `json:"channelKeyName,omitempty"`
	UpstreamModel           string `json:"upstreamModel,omitempty"`
	UpstreamReportedModel   string `json:"upstreamReportedModel,omitempty"`
	UpstreamProtocol        string `json:"upstreamProtocol,omitempty"`
	StatusCode              int    `json:"statusCode,omitempty"`
	UpstreamErrorStatusCode int    `json:"upstreamErrorStatusCode,omitempty"`
	ErrorCode               string `json:"errorCode,omitempty"`
	UpstreamErrorCode       string `json:"upstreamErrorCode,omitempty"`
	ErrorMessage            string `json:"errorMessage,omitempty"`
	ElapsedMs               int64  `json:"elapsedMs"`
	FirstTokenMs            int64  `json:"firstTokenMs,omitempty"`
	Committed               bool   `json:"committed"`
	Retryable               bool   `json:"retryable"`
	Skipped                 bool   `json:"skipped"`
	SkipReason              string `json:"skipReason,omitempty"`
	FailoverFromIndex       int    `json:"failoverFromIndex,omitempty"`
	FailoverReason          string `json:"failoverReason,omitempty"`
}

func (a logAttempt) status() int {
	if a.UpstreamErrorStatusCode != 0 {
		return a.UpstreamErrorStatusCode
	}
	return a.StatusCode
}
func (a logAttempt) outcome() string {
	switch a.ErrorCode {
	case "client_cancelled", "client_disconnect", "protocol_conversion_failed", "protocol_conversion_unsupported":
		return "EXCLUDED"
	}
	status := a.status()
	if a.Skipped || ((status == 400 || status == 422) && !a.Retryable) {
		return "EXCLUDED"
	}
	if status >= 200 && status < 300 && a.ErrorCode == "" && a.UpstreamErrorCode == "" {
		return "SUCCESS"
	}
	return "FAILURE"
}

func compressBody(body []byte) ([]byte, error) {
	var dest bytes.Buffer
	zw := gzip.NewWriter(&dest)
	if _, err := zw.Write(body); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return dest.Bytes(), nil
}
func decompressBody(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer zr.Close()
	return io.ReadAll(zr)
}

func (s *Server) logBody(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, 400, "invalid_request_log_id", "请求日志 ID 无效")
		return
	}
	var gz []byte
	var legacy *string
	err = s.db.QueryRowContext(r.Context(), "select body_gzip,body_base64 from request_log_bodies where log_id=$1", id).Scan(&gz, &legacy)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "request_body_not_recorded", "该请求没有已保存的请求正文")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	var data []byte
	if gz != nil {
		data, err = decompressBody(gz)
	} else if legacy != nil {
		data, err = base64.StdEncoding.DecodeString(*legacy)
	}
	if err != nil {
		fail(w, 500, "request_body_corrupt", "无法读取请求正文")
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, map[string]string{"body": string(data)})
}

func logClip(v string, limit int) string {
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

func scrubLogError(v string) string {
	return logSecret.ReplaceAllString(logClip(v, 8192), "$1***")
}
func logValue[T comparable](v T) any {
	var empty T
	if v == empty {
		return nil
	}
	return v
}

func (s *Server) prepareLog(ctx context.Context, l *requestLog) {
	if l.CreatedAt == 0 {
		l.CreatedAt = nowMS()
	}
	if l.RequestID == "" {
		l.RequestID = newID()
	}
	l.ErrorMessage = scrubLogError(l.ErrorMessage)
	l.UpstreamErrorBody = scrubLogError(l.UpstreamErrorBody)
	l.UpstreamErrorCode = scrubLogError(l.UpstreamErrorCode)
	if l.Attempts == nil {
		l.Attempts = []logAttempt{}
	}
	n := 0
	for i := range l.Attempts {
		a := &l.Attempts[i]
		a.ErrorMessage = scrubLogError(a.ErrorMessage)
		a.UpstreamErrorCode = scrubLogError(a.UpstreamErrorCode)
		if a.Skipped {
			continue
		}
		n++
		a.Index = n
		if n > 1 {
			a.FailoverFromIndex = n - 1
		}
	}
	if l.Price != nil {
		l.Cost = l.Price.charge(*l)
	}
	if l.Body == nil {
		return
	}
	size := len(l.Body)
	l.BodySize = &size
	// Fail closed on a settings read error. Never journal uncaptured bytes.
	settings, err := s.retentionPolicy(ctx)
	if err != nil || !settings.BodyEnabled {
		l.Body = nil
		return
	}
	limit := settings.BodyLimit * 1024
	l.Truncated = size > limit
	if l.Truncated {
		l.Body = []byte(logClip(string(l.Body), limit))
	}
}

func (l requestLog) insert(ctx context.Context, tx *sql.Tx) (int64, error) {
	var tokens [6]any
	u := l.Usage
	if l.UsageKnown {
		tokens = [6]any{u.Input, u.Output, u.Cached, u.CacheWrite, u.Reasoning, u.Total}
	}
	rate := modelPrice{Mode: "token", Tiers: []priceTier{}}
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
        upstream_attempts,attempts_json,request_body_size_bytes,request_body_captured,request_body_truncated,health_indexed
    ) values (
        $1,$2,$3,$4,$5,$6, $7,$8,$9,$10,$11,$12, $13,$14,$15,$16,$17,$18,
        $19,$20,$21,$22,$23,$24, $25,$26,$27,$28,$29,$30, $31,$32,$33,$34,$35,
        $36,$37,$38,$39,$40,$41, $42,$43,$44,$45,$46,true
    ) returning id`,
		logClip(l.RequestID, 64), logValue(logClip(l.TraceID, 32)), logValue(l.ClientKeyID), logValue(l.ClientKeyName), logValue(logClip(l.ClientIP, 64)), logValue(logClip(l.ClientUserAgent, 300)),
		logClip(l.Alias, 100), logValue(l.ChannelID), logValue(l.ChannelName), logValue(l.ChannelKeyID), logValue(l.ChannelKeyName), logValue(logClip(l.UpstreamModel, 200)),
		l.Protocol, logValue(l.UpstreamProtocol), l.Stream, l.StatusCode, logValue(l.FirstTokenMs), l.TotalMs,
		tokens[0], tokens[1], tokens[2], tokens[3], tokens[4], tokens[5],
		logValue(logClip(l.ReasoningEffort, 40)), l.UsageKnown, logValue(l.Cost), logValue(rate.Currency), logValue(rate.Input), logValue(rate.Output),
		rate.Cached, rate.Write, rate.Mode, rate.PerRequest, string(tiers),
		logValue(logClip(l.ErrorCode, 100)), logValue(logClip(l.FailureStage, 20)), logValue(l.ErrorMessage), logValue(logClip(l.UpstreamErrorCode, 200)), logValue(l.UpstreamErrorBody), l.CreatedAt,
		n, string(attempts), l.BodySize, l.Body != nil, l.Truncated).Scan(&id)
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
	return id, indexAttempts(ctx, tx, id, l.CreatedAt, l.Stream, tokens[1], l.Attempts)
}

func indexAttempts(ctx context.Context, tx *sql.Tx, id, createdAt int64, stream, output any, attempts []logAttempt) error {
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
		if i == last {
			tokens = output
		}
		_, err := tx.ExecContext(ctx, `insert into request_attempts(log_id,attempt_index,channel_id,channel_key_id,
            upstream_model,upstream_protocol,stream,outcome,error_code,status_code,first_token_ms,elapsed_ms,output_tokens,created_at)
            values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) on conflict do nothing`,
			id, ordinal, logClip(a.ChannelID, 36), logValue(logClip(a.ChannelKeyID, 36)), logValue(logClip(a.UpstreamModel, 200)),
			logValue(logClip(a.UpstreamProtocol, 40)), stream, a.outcome(), logValue(logClip(code, 8192)), logValue(a.status()), logValue(a.FirstTokenMs), a.ElapsedMs, tokens, createdAt)
		if err != nil {
			return err
		}
	}
	return nil
}
