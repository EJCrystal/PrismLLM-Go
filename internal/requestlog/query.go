package requestlog

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

func logRange(q url.Values) (int64, int64, error) {
	from, err := httpapi.Number(q, "from", 0)
	if err != nil {
		return 0, 0, err
	}
	to, err := httpapi.Number(q, "to", 1<<63-1)
	if from < 0 || from > to {
		return 0, 0, errors.New("invalid date range")
	}
	return from, to, err
}

func (s *Service) logFilters(w http.ResponseWriter, r *http.Request) {
	from, to, err := logRange(r.URL.Query())
	if err != nil {
		httpapi.Fail(w, 400, "invalid_log_range", "时间范围无效")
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
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, 200, data)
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
      and ($10::bigint is null or l.id=$10)
      and ($11='' or l.request_id=$11) and ($12='' or l.trace_id=$12)
      and ($13='' or l.client_key_id=$13) and ($14='' or l.upstream_model=$14)
      and ($15='' or l.protocol=$15)
      and ($16='' or (` + reportFailedSQL + ` and (` + reportErrorSQL + `)=$16))
      and ($17='' or exists (
          select 1 from request_attempts a where a.log_id=l.id and a.channel_id=$17 and a.outcome='FAILURE'
              and ($18='' or coalesce(a.error_code,'HTTP '||a.status_code::text,'unknown')=$18)
              and ($19='' or a.upstream_model=$19) and ($20='' or a.channel_key_id=$20)
      ))
      and ($7='' or strpos(lower(concat_ws(' ',request_id,trace_id,alias,l.channel_id,l.channel_name,
            channel_key_name,upstream_model,protocol,upstream_protocol,status_code,error_code,error_message,
            failure_stage,upstream_error_code,reasoning_effort,reasoning_mode,client_key_name,client_ip,client_user_agent,c.name,k.name,ck.name)),lower($7))>0)
), results as (
    select *, case
        when status_code=499 or error_code in ('client_disconnect','client_cancelled','responses_cancelled') then 'cancelled'
        when ` + reportFailedSQL + ` then 'failed'
        when status_code not between 200 and 299 then 'other'
        when upstream_attempts>1 or exists (
            select 1 from jsonb_array_elements(attempts) a where coalesce(a->>'skipped','false')<>'true'
            having count(*)>1 or bool_or(coalesce(a->>'errorCode','')<>''
                or (jsonb_typeof(a->'statusCode')='number' and a->'statusCode'>='400'::jsonb)
                or (jsonb_typeof(a->'upstreamErrorStatusCode')='number' and a->'upstreamErrorStatusCode'>='400'::jsonb))
        ) then 'recovered' else 'success' end as outcome
    from base
)
select id, jsonb_build_object(
    'id',id,'outcome',outcome,'requestId',request_id,'traceId',trace_id,'clientKeyId',client_key_id,
    'clientKeyName',coalesce(current_client,client_key_name),'clientIp',client_ip,'clientUserAgent',client_user_agent,
    'alias',alias,'channelId',channel_id,'channelName',coalesce(current_channel,channel_name),'channelKeyId',channel_key_id,
    'channelKeyName',coalesce(current_key,channel_key_name),'upstreamModel',upstream_model,'protocol',protocol,
    'upstreamProtocol',upstream_protocol,'stream',stream,'statusCode',status_code,'firstTokenMs',first_token_ms,'totalMs',total_ms,
    'inputTokens',input_tokens,'outputTokens',output_tokens,'cachedTokens',cached_tokens,'cachedWriteTokens',cached_write_tokens,
    'reasoningTokens',reasoning_tokens,'reasoningEffort',reasoning_effort,'reasoningMode',reasoning_mode,'totalTokens',total_tokens,'usageKnown',usage_known)
    || jsonb_build_object(
    'costAmount',cost_amount::text,'partialCost',partial_cost,'costCurrency',cost_currency,'inputPricePerMillion',input_price_per_million::text,
    'outputPricePerMillion',output_price_per_million::text,'cachedInputPricePerMillion',cached_input_price_per_million::text,
    'cachedInputWritePricePerMillion',cached_input_write_price_per_million::text,'pricingMode',pricing_mode,
    'perRequestPrice',per_request_price::text,'priceTiers',tiers,'errorCode',error_code,'failureStage',failure_stage,
    'errorMessage',error_message,'upstreamErrorCode',upstream_error_code,'upstreamErrorBody',upstream_error_body,
    'createdAt',created_at,'upstreamAttempts',upstream_attempts,'attempts',attempts,'requestBodySizeBytes',request_body_size_bytes,
    'requestBodySizeExact',request_body_size_exact,'requestBodyCaptured',request_body_captured,'requestBodyTruncated',request_body_truncated)
from results where $8='' or $8=outcome or ($8='abnormal' and outcome in ('failed','cancelled')) order by id desc limit $9`

func (s *Service) listLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	for name, values := range q {
		if len(values) > 0 {
			q.Set(name, strings.TrimSpace(values[0]))
		}
	}
	from, to, rangeErr := logRange(q)
	before, beforeErr := httpapi.Number(q, "beforeId", 1<<63-1)
	limit, limitErr := httpapi.Number(q, "limit", 100)
	if rangeErr != nil || from == to || beforeErr != nil || limitErr != nil || limit < 1 || limit > 1000 {
		httpapi.Fail(w, 400, "invalid_request_log_query", "分页或时间范围无效")
		return
	}
	status := q.Get("httpStatus")
	if status != "" && status != "2xx" && status != "4xx_5xx" {
		value, err := strconv.Atoi(status)
		if err != nil || value < 100 || value > 599 {
			httpapi.Fail(w, 400, "invalid_http_status", "HTTP 状态码无效")
			return
		}
		status = strconv.Itoa(value)
	}
	switch q.Get("outcome") {
	case "", "failed", "success", "recovered", "cancelled", "other", "abnormal":
	default:
		httpapi.Fail(w, 400, "invalid_request_outcome", "请求结果无效")
		return
	}
	var logID *int64
	if q.Get("logId") != "" {
		id, err := httpapi.Number(q, "logId", 0)
		if err != nil || id <= 0 {
			httpapi.Fail(w, 400, "invalid_log_query", "日志 ID 无效")
			return
		}
		logID = &id
	}
	if q.Get("failedAttemptChannel") == "" && (q.Get("attemptError") != "" || q.Get("attemptModel") != "" || q.Get("attemptKeyId") != "") {
		httpapi.Fail(w, 400, "invalid_log_query", "筛选失败尝试需要指定渠道")
		return
	}
	args := []any{from, to, before, q.Get("channelId"), q.Get("model"), status, q.Get("q"), q.Get("outcome"), min(limit, 500), logID}
	for _, field := range []struct {
		name  string
		limit int
	}{
		{"requestId", 64}, {"traceId", 32}, {"clientKeyId", 36}, {"upstreamModel", 200}, {"protocol", 64}, {"errorCode", 100},
		{"failedAttemptChannel", 36}, {"attemptError", 200}, {"attemptModel", 200}, {"attemptKeyId", 36},
	} {
		value := q.Get(field.name)
		if len(utf16.Encode([]rune(value))) > field.limit || strings.ContainsRune(value, 0) {
			httpapi.Fail(w, 400, "invalid_log_query", field.name+" 参数无效")
			return
		}
		args = append(args, value)
	}
	if keyword := q.Get("q"); len(utf16.Encode([]rune(keyword))) > 2000 || strings.ContainsRune(keyword, 0) {
		httpapi.Fail(w, 400, "invalid_log_query", "搜索关键词无效")
		return
	}
	rows, err := s.db.QueryContext(r.Context(), logListSQL, args...)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer rows.Close()
	items := []map[string]json.RawMessage{}
	for rows.Next() {
		var id int64
		var data []byte
		var item map[string]json.RawMessage
		if err = rows.Scan(&id, &data); err != nil {
			httpapi.DBError(w, err)
			return
		}
		if err = json.Unmarshal(data, &item); err != nil {
			httpapi.DBError(w, err)
			return
		}
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, 200, items)
}
