package redaction

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

// Finish records hit details and their summary atomically. Construct the rows explicitly
// so preview values and restore bindings can never enter the database.
func (s *Service) Finish(ctx context.Context, d *Session, l *requestlog.Entry, logID int64) error {
	if d == nil || len(d.hits) == 0 {
		return nil
	}
	kinds := map[string]int{}
	var total, warned int
	hits := make([]fields, 0, len(d.hits))
	for _, h := range d.hits {
		kinds[h.Kind] += h.Count
		total += h.Count
		if h.Action == "warn" {
			warned += h.Count
		}
		hits = append(hits, fields{"placeholder": h.Placeholder, "kind": h.Kind, "action": h.Action, "count": h.Count, "restored": d.restored[h.Placeholder]})
	}
	hitData, err := json.Marshal(hits)
	if err != nil {
		return err
	}
	kindData, err := json.Marshal(kinds)
	if err != nil {
		return err
	}
	var id int64
	err = s.db.QueryRowContext(ctx, `with entry as (
  insert into redaction_request_logs(request_id,created_at,client_key_id,client_key_name,model_alias,protocol,
     hit_count,masked_count,warned_count,restored_count,unrecovered_count,blocked,kinds_json)
  values ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) returning id,request_id,created_at
 ), details as (
  insert into redaction_hits(request_id,created_at,placeholder,kind,action,request_count,restored_count)
  select entry.request_id,entry.created_at,h.placeholder,h.kind,h.action,h.count,h.restored::integer
  from entry cross join json_to_recordset($14::json) as h(placeholder text,kind text,action text,count integer,restored boolean)
 ) select id from entry`, requestlog.Clip(l.RequestID, 64), l.CreatedAt,
		store.Nullable(requestlog.Clip(l.ClientKeyID, 64)), store.Nullable(requestlog.Clip(l.ClientKeyName, 200)),
		requestlog.Clip(l.Alias, 200), requestlog.Clip(l.Protocol, 32), total, total-warned, warned,
		len(d.restored), len(d.unrecovered), d.Blocked, string(kindData), string(hitData)).Scan(&id)
	if err != nil || d.Blocked || !d.Masked || logID <= 0 {
		return err
	}
	var captured bool
	err = s.db.QueryRowContext(ctx, `select request_body_captured from request_logs where id=$1`, logID).Scan(&captured)
	if err == nil && captured {
		s.comparisons.cache(id, logID, d)
	}
	return err
}

type window struct {
	days     int
	from, to int64
	start    time.Time
}

func queryWindow(q url.Values) window {
	days, err := strconv.Atoi(q.Get("days"))
	if err != nil {
		days = 7
	}
	days = max(1, min(days, 90))
	offset, _ := strconv.Atoi(q.Get("timezoneOffsetMinutes"))
	loc := time.FixedZone("", max(-840, min(offset, 840))*60)
	if zone := strings.TrimSpace(q.Get("timezone")); zone != "" && len(zone) <= 64 {
		if z, err := time.LoadLocation(zone); err == nil {
			loc = z
		}
	}
	now := time.Now().In(loc)
	start := time.Date(now.Year(), now.Month(), now.Day()-days+1, 0, 0, 0, 0, loc)
	from := start.UnixMilli()
	if days == 1 {
		from = now.Add(-24 * time.Hour).UnixMilli()
		start = start.AddDate(0, 0, -1)
		if start.UnixMilli() > from {
			start = start.AddDate(0, 0, -1)
		}
	}
	return window{days, from, now.UnixMilli(), start}
}

const valuesGroup = `select placeholder,kind,sum(request_count) as count,sum(restored_count) as "restoredCount",
 max(created_at) as "lastSeenAt",count(*) as "requestCount",
 count(*) filter(where action='mask' and restored_count=0) as "unrecoveredRequests"
 from redaction_hits where created_at >= $1 `

func (s *Service) values(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	limit, e1 := httpapi.Number(q, "limit", 100)
	offset, e2 := httpapi.Number(q, "offset", 0)
	if e1 != nil || e2 != nil {
		httpapi.Fail(w, 400, "invalid_redaction_query", "分页参数无效")
		return
	}
	order := `count desc,"lastSeenAt" desc,placeholder`
	switch strings.ToLower(q.Get("sort")) {
	case "recent":
		order = `"lastSeenAt" desc,count desc,placeholder`
	case "unrecovered":
		order = `"unrecoveredRequests" desc,` + order
	case "requests":
		order = `"requestCount" desc,` + order
	}
	query := `select row_to_json(v) from (` + valuesGroup + `
  and ($2='' or kind=$2) and ($3='' or strpos(lower(placeholder),lower($3))>0 or strpos(lower(kind),lower($3))>0)
  group by placeholder,kind
  having not $4::boolean or bool_or(action='mask' and restored_count=0)
  order by ` + order + ` limit $5 offset $6) v`
	unrecovered, _ := strconv.ParseBool(q.Get("unrecoveredOnly"))
	rows, err := s.db.QueryContext(r.Context(), query, queryWindow(q).from,
		strings.ToUpper(strings.TrimSpace(q.Get("kind"))), strings.TrimSpace(q.Get("q")),
		unrecovered, max(1, min(limit, 200)), max(0, min(offset, 100000)))
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	items, err := store.ReadJSONRows(rows)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, 200, items)
}

const requestsSQL = `with page as (
 select * from redaction_request_logs r
 where created_at>=$1 and created_at<$2
 and ($3::bigint=0 or (created_at,id)<(coalesce(nullif($4::bigint,0),(select created_at from redaction_request_logs where id=$3)),$3))
 and ($5='' or model_alias=$5) and ($6='' or coalesce(client_key_id,'__unassigned_key__')=$6)
 and ($7='' or protocol=$7) and ($8='' or jsonb_exists(kinds_json::jsonb,$8))
 and ($9::boolean is null or blocked=$9) and (not $10::boolean or unrecovered_count>0)
 and ($11='' or strpos(lower(request_id),lower($11))>0 or exists (
   select 1 from redaction_hits h where h.request_id=r.request_id and h.created_at=r.created_at
    and (strpos(lower(h.placeholder),lower($11))>0 or strpos(lower(h.kind),lower($11))>0)))
 and case $12::text when 'block' then blocked when 'warn' then warned_count>0
  when 'mask' then (not blocked and masked_count>0) or exists (
    select 1 from redaction_hits h where h.request_id=r.request_id and h.created_at=r.created_at and action='mask')
  else true end
 order by created_at desc,id desc limit $13
), details as (
 select p.id,json_agg(json_build_object('placeholder',h.placeholder,'kind',h.kind,'action',h.action,
   'requestCount',h.request_count,'restoredCount',h.restored_count) order by h.id) as hits
 from page p join redaction_hits h using(request_id,created_at) group by p.id
)
select p.id,json_build_object('id',p.id,'requestId',request_id,'createdAt',created_at,'clientKeyId',client_key_id,
 'clientKeyName',client_key_name,'modelAlias',model_alias,'protocol',protocol,'hitCount',hit_count,'maskedCount',masked_count,
 'warnedCount',warned_count,'restoredCount',restored_count,'unrecoveredCount',unrecovered_count,'blocked',blocked,
 'kinds',kinds_json::json,'hits',coalesce(d.hits,'[]'))
from page p left join details d using(id) order by created_at desc,p.id desc`

func (s *Service) requests(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	q := r.URL.Query()
	from, e1 := httpapi.Number(q, "from", queryWindow(q).from)
	to, e2 := httpapi.Number(q, "to", 1<<63-1)
	before, e3 := httpapi.Number(q, "beforeId", 0)
	created, e4 := httpapi.Number(q, "beforeCreatedAt", 0)
	limit, e5 := httpapi.Number(q, "limit", 100)
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || e5 != nil || before < 0 || to < from {
		httpapi.Fail(w, 400, "invalid_redaction_query", "分页或时间范围无效")
		return
	}
	var blocked *bool
	if v, err := strconv.ParseBool(q.Get("blocked")); err == nil {
		blocked = &v
	}
	unrecovered, _ := strconv.ParseBool(q.Get("unrecoveredOnly"))
	rows, err := s.db.QueryContext(r.Context(), requestsSQL, from, to, before, created,
		q.Get("model"), q.Get("clientKeyId"), q.Get("protocol"), strings.ToUpper(q.Get("kind")),
		blocked, unrecovered, strings.TrimSpace(q.Get("q")), strings.ToLower(q.Get("action")), max(1, min(limit, 200)))
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer rows.Close()
	items := []fields{}
	for rows.Next() {
		var id int64
		var raw []byte
		if err = rows.Scan(&id, &raw); err != nil {
			httpapi.DBError(w, err)
			return
		}
		item, err := httpapi.DecodeObject(raw)
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		body, comparisons := s.comparisons.lookup(id, false)
		item["redactionComparisonAvailable"] = body != nil
		for _, v := range item["hits"].([]any) {
			hit := v.(fields)
			hit["comparisonAvailable"] = comparisons[hit["placeholder"].(string)] != nil
		}
		items = append(items, item)
	}
	if err = rows.Err(); err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, 200, items)
}
