package routing

import (
	"context"
	"log"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
)

const statsWindow = 24 * time.Hour

type qualitySample struct {
	count                    int
	success, first, duration float64
}

type sample struct {
	qualitySample
	lastSampleAt int64
	hasDuration  bool
	last         fields
}

// record shares success rates across stream types, but only successful attempts
// contribute latency. Cancellation and local rejections cannot renew a sample.
func (v *sample) record(a requestlog.Attempt, stream bool, now int64) {
	outcome := a.Outcome()
	if outcome == "EXCLUDED" {
		return
	}
	if v.count == 0 || v.lastSampleAt < now-statsWindow.Milliseconds() {
		*v = sample{qualitySample: qualitySample{success: 0.5}}
	}
	v.lastSampleAt = now
	v.count++
	v.success *= 0.8
	if outcome != "SUCCESS" {
		return
	}
	v.success += 0.2
	if stream {
		if a.FirstTokenMs > 0 {
			v.first = ewma(v.first, float64(a.FirstTokenMs), v.first > 0)
		}
	} else {
		v.duration = ewma(v.duration, float64(a.ElapsedMs), v.hasDuration)
		v.hasDuration = true
	}
}

func ewma(previous, next float64, initialized bool) float64 {
	if !initialized {
		return next
	}
	return 0.8*previous + 0.2*next
}

// candidateStats falls back to unscoped samples from older attempt logs.
// The caller holds rt.mu.
func (rt *Router) candidateStats(c Candidate, now int64) (qualitySample, qualitySample) {
	id := c.ID()
	fallback := candidateID(c.Channel.ID, c.Key.ID, "")
	history, ok := rt.history[id]
	if !ok {
		history = rt.history[fallback]
	}
	for _, key := range []string{id, fallback} {
		if live := rt.samples[key]; live != nil && live.count > 0 && live.lastSampleAt >= now-statsWindow.Milliseconds() {
			return history, live.qualitySample
		}
	}
	return history, qualitySample{}
}

func (rt *Router) loadHistory(ctx context.Context) error {
	cutoff := time.Now().Add(-statsWindow).UnixMilli()
	rt.mu.Lock()
	for id, live := range rt.samples {
		if live.lastSampleAt < cutoff {
			delete(rt.samples, id)
		}
	}
	rt.mu.Unlock()
	rows, err := rt.db.QueryContext(ctx, `select channel_id,channel_key_id,coalesce(upstream_model,''),count(*),
        avg((outcome='SUCCESS')::int)::float8,
        coalesce(percentile_cont(0.95) within group (order by first_token_ms)
            filter (where outcome='SUCCESS' and stream),0),
        coalesce(percentile_cont(0.95) within group (order by elapsed_ms)
            filter (where outcome='SUCCESS' and not stream),0)
        from request_attempts where created_at >= $1 and outcome <> 'EXCLUDED' and channel_key_id is not null
        group by channel_id,channel_key_id,coalesce(upstream_model,'')`, cutoff)
	if err != nil {
		return err
	}
	defer rows.Close()
	history := map[string]qualitySample{}
	for rows.Next() {
		var channel, key, model string
		var sample qualitySample
		if err = rows.Scan(&channel, &key, &model, &sample.count, &sample.success, &sample.first, &sample.duration); err != nil {
			return err
		}
		history[candidateID(channel, key, model)] = sample
	}
	if err = rows.Err(); err != nil {
		return err
	}
	rt.mu.Lock()
	rt.history = history
	rt.mu.Unlock()
	return nil
}

// RefreshHistory keeps the previous snapshot when a refresh fails.
func (rt *Router) RefreshHistory(ctx context.Context) {
	if err := rt.loadHistory(ctx); err != nil && ctx.Err() == nil {
		log.Printf("routing history: %v", err)
	}
}

// RunHistory refreshes the rolling 24-hour success and latency samples until shutdown.
func (rt *Router) RunHistory(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			rt.RefreshHistory(ctx)
		}
	}
}
