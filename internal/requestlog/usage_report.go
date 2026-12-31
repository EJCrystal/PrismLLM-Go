package requestlog

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

const reportFailedSQL = "(status_code>=400 or coalesce(error_code,'')<>'' or coalesce(upstream_error_code,'')<>'')"

const reportErrorSQL = `case when status_code>=400 and coalesce(error_code,'')='' then status_code::text
    else coalesce(nullif(btrim(error_code,E' \t\n\r\f\013'),''),'unknown_error') end`

const reportFilteredSQL = `with filtered as materialized (
    select client_key_id,client_key_name,channel_id,channel_name,channel_key_id,channel_key_name,upstream_model,protocol,
        ` + reportFailedSQL + ` as failed,
        case when ` + reportFailedSQL + ` then ` + reportErrorSQL + ` end as code,
        case when status_code between 200 and 299 and not ` + reportFailedSQL + ` and total_ms>=0 then total_ms end as latency,
        created_at,input_tokens,output_tokens,cached_tokens,cached_write_tokens,reasoning_tokens,
        coalesce(total_tokens,input_tokens+output_tokens,input_tokens,output_tokens) as total_tokens,
        cost_amount is not null and not partial_cost as priced,usage_known,
        (cost_amount is null or partial_cost) and (upstream_attempts>0 or
            (upstream_attempts is null and (usage_known or upstream_error_code is not null))) as missing_cost,
        greatest(upstream_attempts,1)-1 as failovers,first_token_ms,total_ms,cost_amount
    from request_logs where created_at between $1 and $2 and ($3='' or client_key_id=$3)
        and ($4='' or channel_id=$4) and ($5='' or upstream_model=$5) and ($6='' or protocol=$6)
)`

const reportAggregatesSQL = `count(*) as requests,count(*) filter(where failed) as errors,
        count(*) filter(where priced) as priced_requests,
        count(*) filter(where missing_cost and usage_known) as unpriced_requests,
        count(*) filter(where missing_cost and not usage_known) as unknown_usage_requests,
        count(*) filter(where missing_cost) as missing_costs,
        bool_and(priced and total_tokens is not null) as covered,
        coalesce(sum(input_tokens),0) as input,coalesce(sum(output_tokens),0) as output,
        coalesce(sum(cached_tokens),0) as cached,coalesce(sum(cached_write_tokens),0) as written,
        coalesce(sum(reasoning_tokens),0) as reasoning,coalesce(sum(total_tokens),0) as tokens,
        coalesce(sum(failovers),0) as failovers,avg(first_token_ms) as first_ms,avg(total_ms) as total_ms,
        trim_scale(sum(cost_amount))::text as cost`

const reportUsageJSON = `jsonb_build_object('requests',requests,'errors',errors,
    'inputTokens',input,'outputTokens',output,'cachedTokens',cached,'cachedWriteTokens',written,
    'reasoningTokens',reasoning,'totalTokens',tokens,'costUsd',cost)`

const reportLatencyJSON = `jsonb_build_object('failovers',failovers,
    'avgFirstTokenMs',trunc(first_ms),'avgTotalMs',trunc(total_ms))`

// Rounding to two places before truncating yields the same integer as Kotlin's
// half-even rule. The only ties that can change that integer round to .00.
const reportTotalLatencyJSON = `jsonb_build_object('failovers',failovers,
    'avgFirstTokenMs',trunc(round(first_ms,2)),'avgTotalMs',trunc(round(total_ms,2)))`

const reportTotalsJSON = `jsonb_build_object('activeClientKeys',active,'successfulLatencySamples',samples,
    'p50TotalMs',p50,'p90TotalMs',p90,'p99TotalMs',p99,'pricedRequests',priced_requests,
    'unpricedRequests',unpriced_requests,'unknownUsageRequests',unknown_usage_requests)`

const usageReportSummarySQL = reportFilteredSQL + `, totals as (
    select ` + reportAggregatesSQL + `, count(distinct client_key_id) as active,
        0 as samples,null as p50,null as p90,null as p99 from filtered
)
select 'total',` + reportUsageJSON + ` || ` + reportTotalLatencyJSON + ` || ` + reportTotalsJSON + ` from totals`

// One statement gives the report a consistent view. Costs are summed as NUMERIC.
const usageReportSQL = reportFilteredSQL + `, dimensions as (
    select *, (created_at+$7::bigint)/$8::bigint*$8::bigint-$7::bigint as bucket,
        case when btrim(coalesce(client_key_id,''))='' then '__unassigned_key__' else client_key_id end as client,
        case when btrim(coalesce(channel_id,''))='' then '__unrouted__' else channel_id end as channel,
        case when btrim(coalesce(channel_key_id,''))='' then '__unassigned_channel_key__' else channel_key_id end as credential,
        case when btrim(coalesce(upstream_model,''))='' then '__unresolved_model__' else upstream_model end as model,
        case when btrim(coalesce(protocol,''))='' then '__unknown_protocol__' else protocol end as proto
    from filtered
), groups as (
    select case when grouping(client)=0 then 'byClientKey'
                when grouping(channel)=0 then 'byChannel'
                when grouping(credential)=0 then 'byChannelKey'
                when grouping(model)=0 then 'byModel'
                when grouping(proto)=0 then 'byProtocol'
                when grouping(code)=0 then 'byErrorCode'
                when grouping(bucket)=0 then 'trend' else 'total' end as category,
        coalesce(client,channel,credential,model,proto,code) as ident,bucket,
        case when grouping(client)=0 then max(client_key_name)
             when grouping(channel)=0 then max(channel_name)
             when grouping(credential)=0 then max(channel_key_name)
             else coalesce(model,proto,code) end as label,
        ` + reportAggregatesSQL + `
    from dimensions group by grouping sets ((),client,channel,credential,model,proto,code,bucket)
    having grouping(code)=1 or code is not null
), summary as (
    select count(distinct client_key_id) as active,count(latency) as samples,
        percentile_cont(0.50) within group(order by latency) as p50,
        percentile_cont(0.90) within group(order by latency) as p90,
        percentile_cont(0.99) within group(order by latency) as p99 from filtered
)
select category,` + reportUsageJSON + ` || case
    when category='total' then ` + reportTotalLatencyJSON + ` || ` + reportTotalsJSON + `
    when category='trend' then jsonb_build_object('bucketStart',bucket,'missingCosts',missing_costs,'costCoverageComplete',covered)
    else ` + reportLatencyJSON + ` || jsonb_build_object('id',ident,'name',coalesce(nullif(c.name,''),nullif(k.name,''),nullif(ck.name,''),nullif(label,'')),
        'costCoverageComplete',covered) end
from groups cross join summary
left join channels c on category='byChannel' and c.id=ident
left join client_keys k on category='byClientKey' and k.id=ident
left join channel_keys ck on category='byChannelKey' and ck.id=ident
order by bucket,(case when category='byErrorCode' then requests else tokens end) desc,ident`

func (s *Service) usageReport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	parseTime := func(name string, fallback int64) int64 {
		if timestamp, err := strconv.ParseInt(strings.TrimSpace(q.Get(name)), 10, 64); err == nil {
			return timestamp
		}
		return fallback
	}
	to := parseTime("to", time.Now().UnixMilli())
	from := parseTime("from", to-7*dayMillis)
	if from > to {
		httpapi.Fail(w, 400, "invalid_report_range", "报表开始时间不能晚于结束时间")
		return
	}
	// Unsigned subtraction preserves the full span even across the int64 bounds.
	if uint64(to)-uint64(from) > uint64(30*dayMillis) {
		httpapi.Fail(w, 400, "invalid_report_range", "报表时间范围不能超过 30 天")
		return
	}
	offset, err := strconv.ParseInt(q.Get("timezoneOffsetMinutes"), 10, 32)
	if err != nil {
		offset = 0
	}
	offset = max(-840, min(840, offset))
	granularity, width := "day", dayMillis
	if to-from <= 2*dayMillis {
		granularity, width = "hour", dayMillis/24
	}
	summary := q.Get("summaryOnly")
	if q.Has("summaryOnly") && summary != "true" && summary != "false" {
		httpapi.Fail(w, 400, "invalid_summary_only", "summaryOnly 必须是 true 或 false")
		return
	}
	filter := func(name string) string {
		value := q.Get(name)
		if strings.TrimSpace(value) == "" {
			return ""
		}
		return value
	}
	query := usageReportSQL
	args := []any{from, to, filter("clientKeyId"), filter("channelId"), filter("model"), filter("protocol")}
	if summary == "true" {
		query = usageReportSummarySQL
	} else {
		args = append(args, offset*60_000, width)
	}
	rows, err := s.db.QueryContext(r.Context(), query, args...)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer rows.Close()
	report := map[string]any{"from": from, "to": to, "granularity": granularity}
	for _, key := range []string{"trend", "byClientKey", "byChannel", "byModel", "byChannelKey", "byProtocol", "byErrorCode"} {
		report[key] = []json.RawMessage{}
	}
	for rows.Next() {
		var category string
		var value json.RawMessage
		if err = rows.Scan(&category, &value); err != nil {
			httpapi.DBError(w, err)
			return
		}
		if category == "total" {
			report[category] = value
			continue
		}
		report[category] = append(report[category].([]json.RawMessage), value)
	}
	if err = rows.Err(); err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, 200, report)
}
