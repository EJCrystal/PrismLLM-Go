package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"time"
)

const healthHour int64 = 3_600_000
const healthSampleThreshold = 20
const warningRate = 0.05
const criticalRate = 0.20

type healthMetrics struct {
	Attempts     int64    `json:"attempts"`
	Successes    int64    `json:"successes"`
	Failures     int64    `json:"failures"`
	Excluded     int64    `json:"excluded"`
	SuccessRate  *float64 `json:"successRate"`
	FirstSamples int64    `json:"firstTokenSamples"`
	P50First     *float64 `json:"p50FirstTokenMs"`
	P95First     *float64 `json:"p95FirstTokenMs"`
	P50Total     *float64 `json:"p50TotalMs"`
	P95Total     *float64 `json:"p95TotalMs"`
	TPS          *float64 `json:"outputTokensPerSecond"`
	TPSSamples   int64    `json:"throughputSamples"`
	LastSuccess  *int64   `json:"lastSuccessAt"`
	LastFailure  *int64   `json:"lastFailureAt"`
	LastObserved *int64   `json:"lastObservedAt"`
}

func healthRatio(n, total int64) *float64 {
	if total == 0 {
		return nil
	}
	v := float64(n) / float64(total)
	return &v
}

type healthSnapshot struct {
	From    int64         `json:"from"`
	To      int64         `json:"to"`
	Metrics healthMetrics `json:"metrics"`
	State   string        `json:"state"`
	Reason  string        `json:"reason"`
}

type healthWindow struct {
	from, to int64
	channel  string
	tx       *sql.Tx
}

// Only the dimension expression is interpolated, from fixed internal expressions.
// Successful stream samples alone have meaningful time-to-first-token values.
func (p healthWindow) groups(ctx context.Context, dimension string) (map[string]healthMetrics, error) {
	rows, err := p.tx.QueryContext(ctx, `select `+dimension+` as dimension,
          count(*) filter(where outcome <> 'EXCLUDED'),count(*) filter(where outcome = 'SUCCESS'),
          count(*) filter(where outcome = 'FAILURE'),count(*) filter(where outcome = 'EXCLUDED'),
          count(first_token_ms) filter(where outcome = 'SUCCESS' and stream),
          percentile_cont(0.5) within group(order by first_token_ms) filter(where outcome = 'SUCCESS' and stream),
          percentile_cont(0.95) within group(order by first_token_ms) filter(where outcome = 'SUCCESS' and stream),
          percentile_cont(0.5) within group(order by elapsed_ms) filter(where outcome = 'SUCCESS'),
          percentile_cont(0.95) within group(order by elapsed_ms) filter(where outcome = 'SUCCESS'),
          count(*) filter(where outcome = 'SUCCESS' and stream and output_tokens > 0 and elapsed_ms > first_token_ms),
          percentile_cont(0.5) within group(order by output_tokens * 1000.0 / nullif(elapsed_ms-first_token_ms,0))
              filter(where outcome = 'SUCCESS' and stream and output_tokens > 0 and elapsed_ms > first_token_ms),
          max(created_at) filter(where outcome = 'SUCCESS'),max(created_at) filter(where outcome='FAILURE'),
          max(created_at) filter(where outcome <> 'EXCLUDED')
        from request_attempts where created_at >= $1 and created_at < $2 and ($3='' or channel_id=$3)
        group by dimension`, p.from, p.to, p.channel)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	groups := map[string]healthMetrics{}
	for rows.Next() {
		var id string
		var m healthMetrics
		if err = rows.Scan(&id, &m.Attempts, &m.Successes, &m.Failures, &m.Excluded, &m.FirstSamples, &m.P50First, &m.P95First,
			&m.P50Total, &m.P95Total, &m.TPSSamples, &m.TPS, &m.LastSuccess, &m.LastFailure, &m.LastObserved); err != nil {
			return nil, err
		}
		m.SuccessRate = healthRatio(m.Successes, m.Attempts)
		groups[id] = m
	}
	return groups, rows.Err()
}

type healthRequests struct {
	Requests     int64    `json:"requests"`
	Successes    int64    `json:"successes"`
	SuccessRate  *float64 `json:"successRate"`
	Failovers    int64    `json:"failoverRequests"`
	FailoverRate *float64 `json:"failoverRate"`
	Legacy       int64    `json:"legacyRequests"`
}

func (p healthWindow) requests(ctx context.Context) (map[string]healthRequests, error) {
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
	requests := map[string]healthRequests{}
	for rows.Next() {
		var id string
		var v healthRequests
		if err = rows.Scan(&id, &v.Requests, &v.Successes, &v.Failovers, &v.Legacy); err != nil {
			return nil, err
		}
		v.SuccessRate = healthRatio(v.Successes, v.Requests)
		v.FailoverRate = healthRatio(v.Failovers, v.Requests)
		requests[id] = v
	}
	return requests, rows.Err()
}

func (p healthWindow) latest(ctx context.Context) (map[string][]json.RawMessage, error) {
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

func (p healthWindow) pending(ctx context.Context) (map[string]int64, error) {
	rows, err := p.tx.QueryContext(ctx, `select coalesce(channel_id,''),coalesce(attempts_json,'[]'),created_at
        from request_logs where not health_indexed and created_at >= $1 and created_at < $2`, p.from, p.to)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	latest := map[string]int64{}
	for rows.Next() {
		var id string
		var raw []byte
		var at int64
		if err = rows.Scan(&id, &raw, &at); err != nil {
			return nil, err
		}
		latest[id] = max(latest[id], at)
		var attempts []logAttempt
		if json.Unmarshal(raw, &attempts) == nil {
			for _, a := range attempts {
				if !a.Skipped {
					latest[a.ChannelID] = max(latest[a.ChannelID], at)
				}
			}
		}
	}
	return latest, rows.Err()
}

// Existing installations can contain request logs written before the attempt
// index was introduced. Commit each row independently so restart is harmless.
func (s *Server) indexHistoricalHealth(ctx context.Context) {
	for ctx.Err() == nil {
		var ids []int64
		var raw []byte
		err := s.db.QueryRowContext(ctx, `select array_to_json(array(select id from request_logs where not health_indexed and created_at >= $1
            order by created_at desc,id desc limit 250))`, nowMS()-30*dayMillis).Scan(&raw)
		if err == nil {
			err = json.Unmarshal(raw, &ids)
		}
		if err == nil && len(ids) == 0 {
			return
		}
		for _, id := range ids {
			if ctx.Err() != nil {
				return
			}
			if e := s.indexHealthLog(ctx, id); e != nil {
				err = e
			}
		}
		pause := 250 * time.Millisecond
		if err != nil {
			log.Printf("channel health indexing paused: %T", err)
			pause = 30 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

func (s *Server) indexHealthLog(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var raw []byte
	var stream *bool
	var output *int64
	var at int64
	err = tx.QueryRowContext(ctx, `select coalesce(attempts_json,'[]'),stream,case when usage_known then output_tokens end,created_at
      from request_logs where id=$1 and not health_indexed for update`, id).Scan(&raw, &stream, &output, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var attempts []logAttempt
	if json.Unmarshal(raw, &attempts) != nil {
		attempts = nil
	}
	if err = indexAttempts(ctx, tx, id, at, stream, output, attempts); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "update request_logs set health_indexed=true where id=$1", id); err != nil {
		return err
	}
	return tx.Commit()
}
