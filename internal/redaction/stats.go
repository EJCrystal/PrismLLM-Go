package redaction

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

const statsSQL = `with logs as materialized (
 select model_alias,client_key_id,client_key_name,created_at,masked_count,warned_count,restored_count,unrecovered_count,blocked
 from redaction_request_logs where created_at >= $1
), models as (
 select null::text as id,model_alias as name,count(*) as requests,sum(masked_count) as "maskedCount"
 from logs group by model_alias order by "maskedCount" desc,requests desc,name limit 200
), clients as (
 select coalesce(client_key_id,'__unassigned_key__') as id,coalesce(max(client_key_name),client_key_id,'未知密钥') as name,
 count(*) as requests,sum(masked_count) as "maskedCount"
 from logs group by client_key_id order by "maskedCount" desc,requests desc,id limit 200
), kinds as (
 select kind,sum(request_count) as count from redaction_hits where created_at >= $1 group by kind order by count desc,kind
), top_values as (` + valuesGroup + `group by placeholder,kind order by count desc,"lastSeenAt" desc,placeholder limit 10
), daily as (
 select ($2::bigint[])[width_bucket(created_at,$2::bigint[])] as "bucketStart",count(*) as requests,
 sum(masked_count) as "maskedCount",sum(warned_count) as "warnedCount",count(*) filter(where blocked) as "blockedRequests"
 from logs group by 1 order by 1
), hourly as (
 select ($3::bigint[])[width_bucket(created_at,$3::bigint[])] as "bucketStart",count(*) as requests,
 sum(masked_count) as "maskedCount",sum(warned_count) as "warnedCount",count(*) filter(where blocked) as "blockedRequests"
 from logs where cardinality($3::bigint[])>0 group by 1 order by 1
)
select json_build_object('from',$1,'to',$4::bigint,'days',$5::int,'requests',count(*),
 'maskedCount',coalesce(sum(masked_count),0),'warnedCount',coalesce(sum(warned_count),0),
 'distinctValues',(select count(distinct placeholder) from redaction_hits where created_at>=$1),
 'restoredCount',coalesce(sum(restored_count),0),'unrecoveredCount',coalesce(sum(unrecovered_count),0),
 'blockedRequests',count(*) filter(where blocked),
 'byKind',coalesce((select json_agg(k) from kinds k),'[]'),
 'byModel',coalesce((select json_agg(m) from (select * from models limit 10) m),'[]'),
 'byClientKey',coalesce((select json_agg(c) from (select * from clients limit 10) c),'[]'),
 'availableModels',coalesce((select json_agg(name) from models),'[]'),
 'availableClientKeys',coalesce((select json_agg(c) from clients c),'[]'),
 'daily',coalesce((select json_agg(d) from daily d),'[]'),
 'hourly',coalesce((select json_agg(h) from hourly h),'[]'),
 'topValues',coalesce((select json_agg(v) from top_values v),'[]')) from logs`

func (s *Service) stats(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	window := queryWindow(r.URL.Query())
	// Generate local day boundaries, including short and long DST days. A
	// rolling 24-hour window groups repeated local hours into separate buckets.
	var daily, hourly []int64
	for day := window.start; day.UnixMilli() <= window.to; day = day.AddDate(0, 0, 1) {
		daily = append(daily, day.UnixMilli())
	}
	if window.days == 1 {
		for hour := window.start; hour.UnixMilli() <= window.to; hour = hour.Add(time.Hour) {
			hourly = append(hourly, hour.UnixMilli())
		}
	}
	var result json.RawMessage
	err := s.db.QueryRowContext(r.Context(), statsSQL, window.from, daily, hourly, window.to, window.days).Scan(&result)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, 200, result)
}
