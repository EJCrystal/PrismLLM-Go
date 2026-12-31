package routing

import (
	"cmp"
	"math/rand/v2"
	"slices"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
)

type affinityBinding struct {
	id      string
	expires int64
}

// Remember stores the successful candidate for later requests with the same affinity key.
func (rt *Router) Remember(key, id string) {
	if key == "" {
		return
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()

	limit := max(1, config.Int("ROUTING_AFFINITY_MAX_ENTRIES", 20000))
	if len(rt.bindings) >= limit {
		var oldest string
		for k, v := range rt.bindings {
			if oldest == "" || v.expires < rt.bindings[oldest].expires {
				oldest = k
			}
		}
		delete(rt.bindings, oldest)
	}
	rt.bindings[key] = affinityBinding{id, time.Now().UnixMilli() + int64(config.Int("ROUTING_AFFINITY_TTL_MS", 900000))}
}

type groupScore struct {
	n, samples, live             int
	success, latency, load       float64
	successSource, latencySource string
}

// Schedule scores a request's candidates in place and orders them for failover.
func (rt *Router) Schedule(pool []Candidate, proto string, stream bool, affinity string, cooling map[string]Cooldown, shuffle bool) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	now := time.Now().UnixMilli()
	groups := map[string]*groupScore{}
	maxLoad := 1
	for _, c := range pool {
		groups[c.Key.ID] = &groupScore{}
		if r := rt.rates[c.Key.ID]; r != nil {
			maxLoad = max(maxLoad, r.active)
		}
	}
	for i := range pool {
		c := &pool[i]
		g := groups[c.Key.ID]
		g.n++
		c.Cooldown, c.scope = EffectiveCooldown(cooling, now, c.Channel.ID, c.Key.ID, c.Upstream)
		active := 0
		if r := rt.rates[c.Key.ID]; r != nil {
			active = r.active
		}
		g.load = (1 - float64(active)/float64(maxLoad)) * 2 / 9
		key := sampleKey(c.ID(), stream)
		hist, live := rt.history[key], rt.samples[key]
		success, latency := 0.5, 0.5
		var ms float64
		source := "neutral"
		if hist.count >= 20 {
			success = hist.success
			ms = hist.latency
			source = "historical"
		}
		if live != nil {
			g.live += live.count
			if live.count >= 5 {
				success = float64(live.successes) / float64(live.count)
				source = "live"
				duration := live.duration
				if stream {
					duration = live.first
				}
				ms = float64(duration) / float64(live.count)
			}
		}
		g.successSource = source
		g.latencySource = "neutral"
		if ms > 0 {
			scale := 60000.0
			if stream {
				scale = 30000
			}
			latency = 1 - min(1, ms/scale)
			g.latencySource = source
		}
		g.samples += hist.count
		g.success += success * 4 / 9
		g.latency += latency * 3 / 9
	}
	for i := range pool {
		c := &pool[i]
		g := groups[c.Key.ID]
		success := g.success / float64(g.n)
		latency := g.latency / float64(g.n)
		c.score = (success + latency + g.load) * float64(c.Policy.Weight) / 100
		phase := "regular"
		if c.Cooldown.Blocked(now) {
			phase = "cooldown_fallback"
		}
		c.breakdown = fields{
			"total": c.score, "success": success, "latency": latency, "load": g.load,
			"samples": g.samples, "liveSamples": g.live, "successSource": g.successSource,
			"latencySource": g.latencySource, "groupSize": g.n, "applied": len(groups) > 1,
			"sampledAt": now, "stream": stream, "protocol": proto, "phase": phase,
			"routeWeight": c.Policy.Weight, "quality": success + latency + g.load,
		}
		if c.rank > 0 && c.rank < unpreferredRank {
			c.breakdown["preferredRank"] = c.rank
		}
	}
	bound := rt.bindings[affinity]
	if bound.expires <= now {
		bound.id = ""
	}
	if shuffle {
		rand.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
	}
	// Cache affinity only breaks score ties within one preference tier.
	slices.SortStableFunc(pool, func(a, b Candidate) int {
		if a.Cooldown.Blocked(now) != b.Cooldown.Blocked(now) {
			if a.Cooldown.Blocked(now) {
				return 1
			}
			return -1
		}
		if a.rank != b.rank {
			return cmp.Compare(a.rank, b.rank)
		}
		if a.score != b.score {
			return cmp.Compare(b.score, a.score)
		}
		if a.ID() == bound.id && b.ID() != bound.id {
			return -1
		}
		if b.ID() == bound.id && a.ID() != bound.id {
			return 1
		}
		return 0
	})
}
