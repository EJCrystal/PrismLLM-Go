package requestlog

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

// One statement gives the report a consistent view while other requests are
// completing. Amounts are summed as NUMERIC and returned as decimal strings.
const usageReportSQL = `with filtered as materialized (
    select client_key_id,client_key_name,channel_id,channel_name,channel_key_id,channel_key_name,upstream_model,protocol,
        status_code>=400 or error_code is not null as failed,
        case when status_code>=400 or error_code is not null then coalesce(error_code,status_code::text) end as code,
        case when status_code between 200 and 299 and coalesce(error_code,'')='' and coalesce(upstream_error_code,'')='' and total_ms>=0 then total_ms end as latency,
        (created_at+$7::bigint)/$8::bigint*$8::bigint-$7::bigint as bucket,
        input_tokens,output_tokens,cached_tokens,cached_write_tokens,reasoning_tokens,total_tokens,
        greatest(upstream_attempts-1,0) as failovers,first_token_ms,total_ms,cost_amount
    from request_logs where created_at between $1 and $2 and ($3='' or client_key_id=$3)
        and ($4='' or channel_id=$4) and ($5='' or upstream_model=$5) and ($6='' or protocol=$6)
), dimensions as (
    select *,coalesce(nullif(btrim(client_key_id),''),'__unassigned_key__') as client,
        coalesce(nullif(btrim(channel_id),''),'__unrouted__') as channel,
        coalesce(nullif(btrim(channel_key_id),''),'__unassigned_channel_key__') as credential,
        coalesce(nullif(btrim(upstream_model),''),'__unresolved_model__') as model,
        coalesce(nullif(btrim(protocol),''),'__unknown_protocol__') as proto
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
        count(*) as requests,count(*) filter(where failed) as errors,
        coalesce(sum(input_tokens),0) as input,coalesce(sum(output_tokens),0) as output,
        coalesce(sum(cached_tokens),0) as cached,coalesce(sum(cached_write_tokens),0) as written,
        coalesce(sum(reasoning_tokens),0) as reasoning,coalesce(sum(total_tokens),0) as tokens,
        coalesce(sum(failovers),0) as failovers,trunc(avg(first_token_ms)) as first_ms,trunc(avg(total_ms)) as total_ms,sum(cost_amount)::text as cost
    from dimensions group by grouping sets ((),client,channel,credential,model,proto,code,bucket)
    having grouping(code)=1 or code is not null
), summary as (
    select count(distinct client_key_id) as active,count(latency) as samples,
        percentile_cont(0.50) within group(order by latency) as p50,
        percentile_cont(0.90) within group(order by latency) as p90,
        percentile_cont(0.99) within group(order by latency) as p99 from filtered
)
select category,jsonb_build_object(
    'requests',requests,'errors',errors,
    'inputTokens',input,'outputTokens',output,'cachedTokens',cached,'cachedWriteTokens',written,
    'reasoningTokens',reasoning,'totalTokens',tokens,'costUsd',cost
) || case when category='trend' then jsonb_build_object('bucketStart',bucket)
          else jsonb_build_object('failovers',failovers,'avgFirstTokenMs',first_ms,'avgTotalMs',total_ms) end
  || case when category='total' then jsonb_build_object('activeClientKeys',active,'successfulLatencySamples',samples,
              'p50TotalMs',p50,'p90TotalMs',p90,'p99TotalMs',p99)
          when category='trend' then '{}'::jsonb
          when category='byErrorCode' then jsonb_build_object('id',ident,'name',label,'inputTokens',0,'outputTokens',0,
              'cachedTokens',0,'cachedWriteTokens',0,'reasoningTokens',0,'totalTokens',0,'costUsd',null,'failovers',0,'avgFirstTokenMs',null,'avgTotalMs',null)
          else jsonb_build_object('id',ident,'name',coalesce(c.name,k.name,ck.name,label)) end
from groups cross join summary
left join channels c on category='byChannel' and c.id=ident
left join client_keys k on category='byClientKey' and k.id=ident
left join channel_keys ck on category='byChannelKey' and ck.id=ident
order by bucket,requests desc,ident`

func (s *Service) usageReport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	to, toErr := httpapi.Number(q, "to", time.Now().UnixMilli())
	from, fromErr := httpapi.Number(q, "from", to-7*dayMillis)
	offset, offsetErr := httpapi.Number(q, "timezoneOffsetMinutes", 0)
	if fromErr != nil || toErr != nil || from > to || from < 0 || to-from > 30*dayMillis {
		httpapi.Fail(w, 400, "invalid_report_range", "报表时间范围无效或超过 30 天")
		return
	}
	if offsetErr != nil || offset < -840 || offset > 840 {
		httpapi.Fail(w, 400, "invalid_timezone_offset", "时区偏移无效")
		return
	}
	granularity, width := "day", dayMillis
	if to-from <= 2*dayMillis {
		granularity, width = "hour", dayMillis/24
	}
	rows, err := s.db.QueryContext(r.Context(), usageReportSQL, from, to, q.Get("clientKeyId"), q.Get("channelId"), q.Get("model"), q.Get("protocol"), offset*60_000, width)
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
