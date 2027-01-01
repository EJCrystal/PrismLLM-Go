package routing

import (
	"cmp"
	"math"
	"slices"
	"time"
)

const (
	minHistory = 20
	minLive    = 5
)

type groupScore struct {
	n, samples, live, position             int
	success, latency, load, quality, total float64
	successSource, latencySource           string
}

func sampleSource(current, next string) string {
	if current == "" || current == next {
		return next
	}
	return "mixed"
}

// add scores one alias. Latency falls back independently when a key has live
// outcomes but no successful response for the requested streaming mode.
func (g *groupScore) add(history, live qualitySample, stream bool, weight float64) {
	success, latency := 0.5, 0.5
	successSource, latencySource := "neutral", "neutral"
	if live.count >= minLive {
		success, successSource = live.success, "live"
	} else if history.count >= minHistory {
		success, successSource = history.success, "historical"
	}
	liveMs, historyMs, scale := live.duration, history.duration, 60000.0
	if stream {
		liveMs, historyMs, scale = live.first, history.first, 30000
	}
	if live.count >= minLive && liveMs > 0 {
		latency, latencySource = 1-min(1, liveMs/scale), "live"
	} else if history.count >= minHistory && historyMs > 0 {
		latency, latencySource = 1-min(1, historyMs/scale), "historical"
	}
	if g.n == 0 {
		g.samples, g.live = history.count, live.count
	}
	g.samples = min(g.samples, history.count)
	g.live = min(g.live, live.count)
	g.successSource = sampleSource(g.successSource, successSource)
	g.latencySource = sampleSource(g.latencySource, latencySource)
	g.n++
	g.success += success * (4.0 / 7) * weight
	g.latency += latency * (3.0 / 7) * weight
	quality := roundScore((4*success + 3*latency) / 7)
	g.quality += quality
	g.total += quality * weight
}

// roundScore keeps equal scores tied at the gateway's 12-decimal precision.
func roundScore(value float64) float64 { return math.RoundToEven(value*1e12) / 1e12 }

// Schedule orders credentials by preference and weighted quality. Ties use
// occupancy and original catalog position, keeping aliases of a key together.
func (rt *Router) Schedule(pool []Candidate, proto string, stream bool, affinity string, cooling map[string]Cooldown) uint64 {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	now := time.Now().UnixMilli()
	groups := map[string]*groupScore{}
	maxLoad := 1
	coldStart := len(pool) > 1
	for i := range pool {
		c := &pool[i]
		g := groups[c.Key.ID]
		if g == nil {
			g = &groupScore{position: i}
			groups[c.Key.ID] = g
			if r := rt.rates[c.Key.ID]; r != nil {
				maxLoad = max(maxLoad, r.active)
			}
		}
		c.Cooldown, c.scope = EffectiveCooldown(cooling, now, c.Channel.ID, c.Key.ID, c.Upstream)
		history, live := rt.candidateStats(*c, now)
		g.add(history, live, stream, float64(c.Policy.Weight)/100)
		coldStart = coldStart && history.count < minHistory && live.count < minLive
	}
	for i := range pool {
		c := &pool[i]
		g := groups[c.Key.ID]
		g.load = 1
		if r := rt.rates[c.Key.ID]; r != nil {
			g.load -= float64(r.active) / float64(maxLoad)
		}
		n := float64(g.n)
		success, latency := g.success/n, g.latency/n
		c.score = roundScore(g.total / n)
		phase := "regular"
		if c.Cooldown.Blocked(now) {
			phase = "cooldown_fallback"
		}
		c.breakdown = fields{
			"total": c.score, "success": success, "latency": latency, "load": g.load,
			"samples": g.samples, "liveSamples": g.live, "successSource": g.successSource,
			"latencySource": g.latencySource, "groupSize": g.n, "applied": len(groups) > 1,
			"sampledAt": now, "stream": stream, "protocol": proto, "phase": phase,
			"routeWeight": c.Policy.Weight, "quality": g.quality / n,
		}
		if coldStart {
			c.breakdown["reason"] = "cold_start"
		}
		if c.rank > 0 && c.rank < unpreferredRank {
			c.breakdown["preferredRank"] = c.rank
		}
	}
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
		left, right := groups[a.Key.ID], groups[b.Key.ID]
		return cmp.Or(cmp.Compare(right.load, left.load), cmp.Compare(left.position, right.position))
	})
	if affinity == "" || len(pool) == 0 {
		return 0
	}
	bound := rt.bindings[affinity]
	if bound.expires <= now {
		if len(pool) < 2 {
			return 0
		}
		bound = rt.bindLocked(affinity, pool[0].KeyRef(), now)
	} else {
		bound = rt.bindLocked(affinity, bound.id, now)
	}
	// A binding breaks ties only in the best available tier, after idle load.
	first := pool[0]
	end := 0
	for _, c := range pool {
		if c.rank != first.rank || c.score != first.score || c.Cooldown.Blocked(now) != first.Cooldown.Blocked(now) || groups[c.Key.ID].load != groups[first.Key.ID].load {
			break
		}
		end++
	}
	slices.SortStableFunc(pool[:end], func(a, b Candidate) int {
		if a.KeyRef() == b.KeyRef() {
			return 0
		}
		if a.KeyRef() == bound.id {
			return -1
		}
		if b.KeyRef() == bound.id {
			return 1
		}
		return 0
	})
	return bound.version
}
