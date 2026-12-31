package routing

import (
	"context"
	"log"
	"strconv"
	"time"
)

type historySample struct {
	count            int
	success, latency float64
}

func sampleKey(id string, stream bool) string { return strconv.FormatBool(stream) + ":" + id }

func (rt *Router) loadHistory(ctx context.Context) error {
	rows, err := rt.db.QueryContext(ctx, `select 'kc:'||channel_id||':'||channel_key_id||':'||upstream_model,stream,count(*),
        avg((outcome='SUCCESS')::int)::float8,coalesce(percentile_cont(0.95) within group
            (order by case when stream then first_token_ms else elapsed_ms end),0)
        from request_attempts where created_at>$1 and outcome<>'EXCLUDED'
            and stream is not null and channel_key_id is not null and upstream_model is not null
        group by channel_id,channel_key_id,upstream_model,stream having count(*)>=20`,
		time.Now().Add(-24*time.Hour).UnixMilli())
	if err != nil {
		return err
	}
	defer rows.Close()
	history := map[string]historySample{}
	for rows.Next() {
		var id string
		var stream bool
		var sample historySample
		if err = rows.Scan(&id, &stream, &sample.count, &sample.success, &sample.latency); err != nil {
			return err
		}
		history[sampleKey(id, stream)] = sample
	}
	if err = rows.Err(); err != nil {
		return err
	}
	rt.mu.Lock()
	rt.history = history
	rt.mu.Unlock()
	return nil
}

// RunHistory refreshes the rolling 24-hour success and latency samples until shutdown.
func (rt *Router) RunHistory(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		if err := rt.loadHistory(ctx); err != nil && ctx.Err() == nil {
			log.Printf("routing history: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
