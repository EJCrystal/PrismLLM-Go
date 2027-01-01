package health

import (
	"context"
	"database/sql"
	"encoding/json"

	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
)

const (
	minuteMillis int64 = 60_000
	hourMillis         = 60 * minuteMillis
	dayMillis          = 24 * hourMillis

	// SampleThreshold is the minimum sample size for latency warnings and alerts.
	SampleThreshold = 20
	// WarningRate is the failure fraction that triggers a channel warning.
	WarningRate  = 0.05
	criticalRate = 0.20
)

// Metrics summarizes attempts over a time window. Excluded attempts are counted separately.
type Metrics struct {
	Attempts      int64            `json:"attempts"`
	Successes     int64            `json:"successes"`
	Failures      int64            `json:"failures"`
	OutputLimited int64            `json:"outputLimited"`
	Excluded      int64            `json:"excluded"`
	SuccessRate   *float64         `json:"successRate"`
	FirstSamples  int64            `json:"firstTokenSamples"`
	P50First      *float64         `json:"p50FirstTokenMs"`
	P95First      *float64         `json:"p95FirstTokenMs"`
	P50Total      *float64         `json:"p50TotalMs"`
	P95Total      *float64         `json:"p95TotalMs"`
	TPS           *float64         `json:"outputTokensPerSecond"`
	TPSSamples    int64            `json:"throughputSamples"`
	LastSuccess   *int64           `json:"lastSuccessAt"`
	LastFailure   *int64           `json:"lastFailureAt"`
	LastObserved  *int64           `json:"lastObservedAt"`
	FailureKinds  map[string]int64 `json:"failureKinds"`
}

func metricsAt(groups map[string]Metrics, id string) Metrics {
	if m, ok := groups[id]; ok {
		return m
	}
	return Metrics{FailureKinds: map[string]int64{}}
}

func ratio(n, total int64) *float64 {
	if total == 0 {
		return nil
	}
	v := float64(n) / float64(total)
	return &v
}

// Snapshot includes a channel's observed metrics and the state they imply.
type Snapshot struct {
	From    int64   `json:"from"`
	To      int64   `json:"to"`
	Metrics Metrics `json:"metrics"`
	State   string  `json:"state"`
	Reason  string  `json:"reason"`
}

type window struct {
	from, to        int64
	channel         string
	compact         bool
	tx              *sql.Tx
	cooldownHistory func(channelID string, from, to int64) []routing.CooldownEvent
}

// Only the dimension expression is interpolated, from fixed internal expressions.
// Successful stream samples alone have meaningful time-to-first-token values.
func (p window) groups(ctx context.Context, dimension string) (map[string]Metrics, error) {
	detail := `percentile_cont(0.5) within group(order by elapsed_ms) filter(where outcome = 'SUCCESS'),
          percentile_cont(0.95) within group(order by elapsed_ms) filter(where outcome = 'SUCCESS'),
          count(*) filter(where outcome = 'SUCCESS' and stream and output_tokens > 0 and (attempt_index = 1 or output_tokens_per_attempt) and elapsed_ms > first_token_ms),
          percentile_cont(0.5) within group(order by output_tokens * 1000.0 / nullif(elapsed_ms-first_token_ms,0))
              filter(where outcome = 'SUCCESS' and stream and output_tokens > 0 and (attempt_index = 1 or output_tokens_per_attempt) and elapsed_ms > first_token_ms)`
	if p.compact {
		detail = "null::float8, null::float8, 0, null::float8"
	}
	rows, err := p.tx.QueryContext(ctx, `select `+dimension+` as dimension,
          count(*) filter(where outcome <> 'EXCLUDED'),count(*) filter(where outcome = 'SUCCESS'),
          count(*) filter(where outcome = 'FAILURE'),count(*) filter(where outcome = 'EXCLUDED'),
          count(*) filter(where outcome = 'EXCLUDED' and error_code = 'responses_incomplete'),
          count(*) filter(where failure_kind = 'limited'),count(*) filter(where failure_kind = 'auth'),
          count(*) filter(where failure_kind = 'timeout'),count(*) filter(where failure_kind = 'incomplete'),
          count(*) filter(where failure_kind = 'server'),count(*) filter(where failure_kind = 'other'),
          count(first_token_ms) filter(where outcome = 'SUCCESS' and stream),
          percentile_cont(0.5) within group(order by first_token_ms) filter(where outcome = 'SUCCESS' and stream),
          percentile_cont(0.95) within group(order by first_token_ms) filter(where outcome = 'SUCCESS' and stream),
          `+detail+`,
          max(created_at) filter(where outcome = 'SUCCESS'),max(created_at) filter(where outcome='FAILURE'),
          max(created_at) filter(where outcome <> 'EXCLUDED')
        from (
          select *,case
            when outcome <> 'FAILURE' then null
            when status_code = 429 or error_code in ('rate_limit_exceeded','rate_limit','rate_limit_error') then 'limited'
            when status_code in (401,403) then 'auth'
            when status_code in (408,504) or error_code = 'upstream_timeout' then 'timeout'
            when error_code = 'responses_incomplete' then 'incomplete'
            when status_code >= 500 or error_code in ('upstream_unreachable','stream_interrupted','upstream_empty_stream') then 'server'
            else 'other' end as failure_kind
          from request_attempts where created_at >= $1 and created_at < $2 and ($3='' or channel_id=$3)
        ) attempts_by_cause
        group by dimension`, p.from, p.to, p.channel)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	groups := map[string]Metrics{}
	for rows.Next() {
		var id string
		var m Metrics
		var limited, auth, timeout, incomplete, server, other int64
		if err = rows.Scan(&id, &m.Attempts, &m.Successes, &m.Failures, &m.Excluded, &m.OutputLimited,
			&limited, &auth, &timeout, &incomplete, &server, &other, &m.FirstSamples, &m.P50First, &m.P95First,
			&m.P50Total, &m.P95Total, &m.TPSSamples, &m.TPS, &m.LastSuccess, &m.LastFailure, &m.LastObserved); err != nil {
			return nil, err
		}
		m.FailureKinds = make(map[string]int64)
		for kind, n := range map[string]int64{"limited": limited, "auth": auth, "timeout": timeout, "incomplete": incomplete, "server": server, "other": other} {
			if n > 0 {
				m.FailureKinds[kind] = n
			}
		}
		m.SuccessRate = ratio(m.Successes, m.Attempts)
		groups[id] = m
	}
	return groups, rows.Err()
}

type requestStats struct {
	Requests     int64    `json:"requests"`
	Successes    int64    `json:"successes"`
	SuccessRate  *float64 `json:"successRate"`
	Failovers    int64    `json:"failoverRequests"`
	FailoverRate *float64 `json:"failoverRate"`
	Legacy       int64    `json:"legacyRequests"`
}

type bucketTraffic struct {
	requests, retries int64
}

func (p window) bucketRequests(ctx context.Context, dimension string) (map[string]bucketTraffic, error) {
	rows, err := p.tx.QueryContext(ctx, `select bucket,count(*),count(*) filter(where l.upstream_attempts > 1)
        from (select distinct `+dimension+` as bucket,log_id from request_attempts
              where created_at >= $1 and created_at < $2 and channel_id = $3 and outcome <> 'EXCLUDED') a
        join request_logs l on l.id=a.log_id group by bucket`, p.from, p.to, p.channel)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	traffic := map[string]bucketTraffic{}
	for rows.Next() {
		var id string
		var v bucketTraffic
		if err = rows.Scan(&id, &v.requests, &v.retries); err != nil {
			return nil, err
		}
		traffic[id] = v
	}
	return traffic, rows.Err()
}

func (p window) requests(ctx context.Context) (map[string]requestStats, error) {
	rows, err := p.tx.QueryContext(ctx, `with indexed as (
        select i.channel_id,count(*) as total,
          count(*) filter(where l.status_code between 200 and 299 and l.error_code is null and l.failure_stage is null) as successes,
          count(*) filter(where l.upstream_attempts > 1) as failovers
        from (select distinct channel_id,log_id from request_attempts where created_at >= $1 and created_at < $2
              and outcome <> 'EXCLUDED' and ($3='' or channel_id=$3)) i join request_logs l on l.id=i.log_id group by i.channel_id
    ), legacy as (
        select channel_id,count(*) as n from request_logs where created_at >= $1 and created_at < $2 and health_indexed
           and channel_id is not null and ($3='' or channel_id=$3) and (upstream_attempts is null or upstream_attempts>0)
           and not exists(select 1 from request_attempts a where a.log_id=request_logs.id) group by channel_id
    ) select channel_id,coalesce(total,0),coalesce(successes,0),coalesce(failovers,0),coalesce(n,0)
       from indexed full join legacy using(channel_id)`, p.from, p.to, p.channel)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	requests := map[string]requestStats{}
	for rows.Next() {
		var id string
		var v requestStats
		if err = rows.Scan(&id, &v.Requests, &v.Successes, &v.Failovers, &v.Legacy); err != nil {
			return nil, err
		}
		v.SuccessRate = ratio(v.Successes, v.Requests)
		v.FailoverRate = ratio(v.Failovers, v.Requests)
		requests[id] = v
	}
	return requests, rows.Err()
}

func (p window) latest(ctx context.Context) (map[string][]json.RawMessage, error) {
	rows, err := p.tx.QueryContext(ctx, `select channel_id,json_build_object('logId',log_id,'attemptIndex',attempt_index,
      'createdAt',created_at,'outcome',outcome,'statusCode',status_code,'errorCode',error_code,'upstreamModel',upstream_model,
      'elapsedMs',elapsed_ms,'firstTokenMs',first_token_ms)
    from (select *,row_number() over(partition by channel_id order by created_at desc,log_id desc,attempt_index desc) as rank
       from request_attempts where created_at >= $1 and created_at < $2 and outcome <> 'EXCLUDED' and ($3='' or channel_id=$3)) ranked
    where rank<=30 order by channel_id,created_at,log_id,attempt_index`, max(p.from, p.to-dayMillis), p.to, p.channel)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	latest := map[string][]json.RawMessage{}
	for rows.Next() {
		var id string
		var attempt json.RawMessage
		if err = rows.Scan(&id, &attempt); err != nil {
			return nil, err
		}
		latest[id] = append(latest[id], attempt)
	}
	return latest, rows.Err()
}

func (p window) pending(ctx context.Context) (map[string]int64, error) {
	rows, err := p.tx.QueryContext(ctx, `select coalesce(channel_id,''),coalesce(attempts_json,'[]'),created_at
        from request_logs where not health_indexed and created_at >= $1 and created_at < $2`, p.from, p.to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	latest := map[string]int64{}
	observe := func(id string, at int64) {
		if id == "" || (p.channel != "" && id != p.channel) {
			return
		}
		if previous, ok := latest[id]; !ok || at > previous {
			latest[id] = at
		}
	}
	for rows.Next() {
		var id string
		var raw []byte
		var at int64
		if err = rows.Scan(&id, &raw, &at); err != nil {
			return nil, err
		}
		observe(id, at)
		var attempts []requestlog.Attempt
		if json.Unmarshal(raw, &attempts) == nil {
			for _, a := range attempts {
				if !a.Skipped {
					observe(a.ChannelID, at)
				}
			}
		}
	}
	return latest, rows.Err()
}
