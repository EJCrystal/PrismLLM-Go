package gateway

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

const dayMillis int64 = 86_400_000

func (s *Server) registerUsage(mux *http.ServeMux) {
	for _, path := range []string{"/admin/api/model-prices", "/admin/api/model-default-prices"} {
		mux.HandleFunc("GET "+path, s.prices)
		mux.HandleFunc("POST "+path, s.prices)
		mux.HandleFunc("PUT "+path+"/{id}", s.prices)
		mux.HandleFunc("DELETE "+path+"/{id}", s.prices)
	}
	mux.HandleFunc("POST /admin/api/model-prices/batch", s.prices)
	mux.HandleFunc("GET /admin/api/model-prices/reference", s.priceReference)
	mux.HandleFunc("POST /admin/api/model-suggestions", s.modelSuggestions)
	mux.HandleFunc("GET /admin/api/request-logs", s.listLogs)
	mux.HandleFunc("GET /admin/api/request-logs/{id}/body", s.logBody)
	mux.HandleFunc("GET /admin/api/request-logs/filter-options", s.logFilters)
	mux.HandleFunc("GET /admin/api/usage-report", s.usageReport)
	mux.HandleFunc("GET /admin/api/request-log-retention", s.retentionAPI)
	mux.HandleFunc("PUT /admin/api/request-log-retention", s.retentionAPI)
	mux.HandleFunc("POST /admin/api/request-log-retention/cleanup", s.retentionAPI)
	mux.HandleFunc("GET /admin/api/request-log-bodies/compression", s.compressionAPI)
	mux.HandleFunc("POST /admin/api/request-log-bodies/compression/{action}", s.compressionAPI)
	mux.HandleFunc("GET /admin/api/channel-health", s.channelHealth)
	mux.HandleFunc("GET /admin/api/channels/{id}/health", s.channelHealth)
}

func usageNumber(q url.Values, name string, fallback int64) (int64, error) {
	value := q.Get(name)
	if value == "" {
		return fallback, nil
	}
	return strconv.ParseInt(value, 10, 64)
}
func logRange(q url.Values) (int64, int64, error) {
	from, err := usageNumber(q, "from", 0)
	if err != nil {
		return 0, 0, err
	}
	to, err := usageNumber(q, "to", 1<<63-1)
	if from < 0 || from > to {
		return 0, 0, errors.New("invalid date range")
	}
	return from, to, err
}

func (s *Server) logFilters(w http.ResponseWriter, r *http.Request) {
	from, to, err := logRange(r.URL.Query())
	if err != nil {
		fail(w, 400, "invalid_log_range", "时间范围无效")
		return
	}
	var data json.RawMessage
	err = s.db.QueryRowContext(r.Context(), `with logs as (
        select channel_id,channel_name,alias,status_code from request_logs where created_at >= $1 and created_at < $2
    ), channels_used as (
        select coalesce(channel_id,'__unrouted__') as value,coalesce(max(c.name),max(channel_name),channel_id,'未路由') as label
        from logs left join channels c on c.id=channel_id group by channel_id
    ), models as (select distinct alias as value,alias as label from logs where alias<>''),
    statuses as (select distinct status_code::text as value,status_code::text as label from logs)
    select json_build_object(
        'channels',coalesce((select json_agg(c order by label) from channels_used c),'[]'),
        'models',coalesce((select json_agg(m order by label) from models m),'[]'),
        'statuses',coalesce((select json_agg(s order by label) from statuses s),'[]'))`, from, to).Scan(&data)
	if err != nil {
		dbError(w, err)
		return
	}
	writeJSON(w, 200, data)
}

// Treat malformed pre-migration attempt arrays as empty. jsonb checks allow
// filtering on recovered requests even when upstream_attempts was not stored.
const logListSQL = `with base as (
    select l.*,c.name as current_channel,k.name as current_client,ck.name as current_key,
        (case when attempts_json is json array and pg_input_is_valid(attempts_json,'jsonb') then attempts_json else '[]' end)::jsonb as attempts,
        (case when price_tiers_json is json array and pg_input_is_valid(price_tiers_json,'jsonb') then price_tiers_json else '[]' end)::jsonb as tiers
    from request_logs l
    left join channels c on c.id=l.channel_id
    left join client_keys k on k.id=l.client_key_id
    left join channel_keys ck on ck.id=l.channel_key_id
    where l.created_at>=$1 and l.created_at<$2 and l.id<$3
      and ($4='' or coalesce(l.channel_id,'__unrouted__')=$4)
      and ($5='' or l.alias=$5)
      and ($6='' or ($6='2xx' and l.status_code between 200 and 299)
            or ($6='4xx_5xx' and l.status_code between 400 and 599) or l.status_code::text=$6)
      and ($7='' or strpos(lower(concat_ws(' ',request_id,trace_id,alias,l.channel_id,l.channel_name,
            channel_key_name,upstream_model,protocol,upstream_protocol,status_code,error_code,error_message,
            failure_stage,upstream_error_code,reasoning_effort,client_key_name,client_ip,client_user_agent,c.name,k.name,ck.name)),lower($7))>0)
), results as (
    select *, case
        when status_code=499 or error_code in ('client_disconnect','client_cancelled') then 'cancelled'
        when status_code>=400 or coalesce(error_code,'')<>'' or coalesce(upstream_error_code,'')<>'' then 'failed'
        when status_code not between 200 and 299 then 'other'
        when upstream_attempts>1 or exists (
            select 1 from jsonb_array_elements(attempts) a where coalesce(a->>'skipped','false')<>'true'
            having count(*)>1 or bool_or(coalesce(a->>'errorCode','')<>'' or a->'statusCode'>='400'::jsonb or a->'upstreamErrorStatusCode'>='400'::jsonb)
        ) then 'recovered' else 'success' end as outcome
    from base
)
select id, json_build_object(
    'id',id,'outcome',outcome,'requestId',request_id,'traceId',trace_id,'clientKeyId',client_key_id,
    'clientKeyName',coalesce(current_client,client_key_name),'clientIp',client_ip,'clientUserAgent',client_user_agent,
    'alias',alias,'channelId',channel_id,'channelName',coalesce(current_channel,channel_name),'channelKeyId',channel_key_id,
    'channelKeyName',coalesce(current_key,channel_key_name),'upstreamModel',upstream_model,'protocol',protocol,
    'upstreamProtocol',upstream_protocol,'stream',stream,'statusCode',status_code,'firstTokenMs',first_token_ms,'totalMs',total_ms,
    'inputTokens',input_tokens,'outputTokens',output_tokens,'cachedTokens',cached_tokens,'cachedWriteTokens',cached_write_tokens,
    'reasoningTokens',reasoning_tokens,'reasoningEffort',reasoning_effort,'totalTokens',total_tokens,'usageKnown',usage_known,
    'costAmount',cost_amount::text,'costCurrency',cost_currency,'inputPricePerMillion',input_price_per_million::text,
    'outputPricePerMillion',output_price_per_million::text,'cachedInputPricePerMillion',cached_input_price_per_million::text,
    'cachedInputWritePricePerMillion',cached_input_write_price_per_million::text,'pricingMode',pricing_mode,
    'perRequestPrice',per_request_price::text,'priceTiers',tiers,'errorCode',error_code,'failureStage',failure_stage,
    'errorMessage',error_message,'upstreamErrorCode',upstream_error_code,'upstreamErrorBody',upstream_error_body,
    'createdAt',created_at,'upstreamAttempts',upstream_attempts,'attempts',attempts,'requestBodySizeBytes',request_body_size_bytes,
    'requestBodySizeExact',request_body_size_exact,'requestBodyCaptured',request_body_captured,'requestBodyTruncated',request_body_truncated)
from results where $8='' or $8=outcome or ($8='abnormal' and outcome in ('failed','cancelled')) order by id desc limit $9`

func (s *Server) listLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	from, to, rangeErr := logRange(q)
	before, beforeErr := usageNumber(q, "beforeId", 1<<63-1)
	limit, limitErr := usageNumber(q, "limit", 100)
	if rangeErr != nil || beforeErr != nil || limitErr != nil || limit < 1 || limit > 1000 {
		fail(w, 400, "invalid_request_log_query", "分页或时间范围无效")
		return
	}
	status := q.Get("httpStatus")
	if status != "" && status != "2xx" && status != "4xx_5xx" {
		value, err := strconv.Atoi(status)
		if err != nil || value < 100 || value > 599 {
			fail(w, 400, "invalid_http_status", "HTTP 状态码无效")
			return
		}
	}
	switch q.Get("outcome") {
	case "", "failed", "success", "recovered", "cancelled", "other", "abnormal":
	default:
		fail(w, 400, "invalid_request_outcome", "请求结果无效")
		return
	}
	rows, err := s.db.QueryContext(r.Context(), logListSQL, from, to, before, q.Get("channelId"), q.Get("model"), status, strings.TrimSpace(q.Get("q")), q.Get("outcome"), min(limit, 500))
	if err != nil {
		dbError(w, err)
		return
	}
	defer rows.Close()
	items := []map[string]json.RawMessage{}
	for rows.Next() {
		var id int64
		var data []byte
		var item map[string]json.RawMessage
		if err = rows.Scan(&id, &data); err != nil {
			dbError(w, err)
			return
		}
		if err = json.Unmarshal(data, &item); err != nil {
			dbError(w, err)
			return
		}
		item["redactionComparisonAvailable"] = json.RawMessage(strconv.FormatBool(s.hasComparison(id)))
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		dbError(w, err)
		return
	}
	writeJSON(w, 200, items)
}

func readJSONRows(rows *sql.Rows) ([]json.RawMessage, error) {
	defer rows.Close()
	items := []json.RawMessage{}
	for rows.Next() {
		var data json.RawMessage
		if err := rows.Scan(&data); err != nil {
			return nil, err
		}
		items = append(items, data)
	}
	return items, rows.Err()
}
