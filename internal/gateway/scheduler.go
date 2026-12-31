package gateway

import (
	"cmp"
	"context"
	"encoding/json"
	"log"
	"math/rand/v2"
	"net/http"
	"slices"
	"strconv"
	"time"
)

type cooldown struct {
	until  int64
	reason string
}

func (c candidate) keyRef() string { return "key:" + c.channel.ID + ":" + c.key.ID }
func (s *Server) cooldowns(ctx context.Context) (map[string]cooldown, error) {
	rows, err := s.db.QueryContext(ctx, "select state_key,cooldown_until,coalesce(reason,'') from cooldown_state where cooldown_until>$1", nowMS())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	values := map[string]cooldown{}
	for rows.Next() {
		var k string
		var value cooldown
		if err = rows.Scan(&k, &value.until, &value.reason); err != nil {
			return nil, err
		}
		values[k] = value
	}
	return values, rows.Err()
}
func (s *Server) clearCooldown(ctx context.Context, channel, key, model string) error {
	prefix := "kc:" + channel + ":"
	keyPrefix := "key:" + channel + ":"
	switch {
	case model != "":
		_, err := s.db.ExecContext(ctx, "delete from cooldown_state where state_key=$1", prefix+key+":"+model)
		return err
	case key != "":
		_, err := s.db.ExecContext(ctx, "delete from cooldown_state where state_key=$1 or starts_with(state_key,$2)", keyPrefix+key, prefix+key+":")
		return err
	default:
		_, err := s.db.ExecContext(ctx, "delete from cooldown_state where state_key=$1 or starts_with(state_key,$2) or starts_with(state_key,$3)", "ch:"+channel, keyPrefix, prefix)
		return err
	}
}

func sampleKey(id string, stream bool) string { return strconv.FormatBool(stream) + ":" + id }
func (s *Server) loadHistory(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `select 'kc:'||channel_id||':'||channel_key_id||':'||upstream_model,stream,count(*),
 avg((outcome='SUCCESS')::int)::float8,coalesce(percentile_cont(0.95) within group (order by case when stream then first_token_ms else elapsed_ms end),0)
 from request_attempts where created_at>$1 and outcome<>'EXCLUDED' and stream is not null and channel_key_id is not null and upstream_model is not null
 group by channel_id,channel_key_id,upstream_model,stream having count(*)>=20`, time.Now().Add(-24*time.Hour).UnixMilli())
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
	s.routing.Lock()
	s.routing.history = history
	s.routing.Unlock()
	return nil
}
func (s *Server) runHistory(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()
	for {
		if err := s.loadHistory(ctx); err != nil && ctx.Err() == nil {
			log.Printf("routing history: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
func (rt *routerState) remember(key, id string) {
	if key == "" {
		return
	}
	rt.Lock()
	defer rt.Unlock()
	if rt.bindings == nil {
		rt.bindings = map[string]affinityBinding{}
	}
	limit := max(1, envInt("ROUTING_AFFINITY_MAX_ENTRIES", 20000))
	if len(rt.bindings) >= limit {
		var oldest string
		for k, v := range rt.bindings {
			if oldest == "" || v.expires < rt.bindings[oldest].expires {
				oldest = k
			}
		}
		delete(rt.bindings, oldest)
	}
	rt.bindings[key] = affinityBinding{id, nowMS() + int64(envInt("ROUTING_AFFINITY_TTL_MS", 900000))}
}

type groupScore struct {
	n, samples, live             int
	success, latency, load       float64
	successSource, latencySource string
}

func (rt *routerState) schedule(pool []candidate, proto string, stream bool, affinity string, cooling map[string]cooldown, shuffle bool) {
	rt.Lock()
	defer rt.Unlock()
	now := nowMS()
	groups := map[string]*groupScore{}
	maxLoad := 1
	for _, c := range pool {
		groups[c.key.ID] = &groupScore{}
		if r := rt.rates[c.key.ID]; r != nil {
			maxLoad = max(maxLoad, r.active)
		}
	}
	for i := range pool {
		c := &pool[i]
		g := groups[c.key.ID]
		g.n++
		for scope, id := range map[string]string{"channel": "ch:" + c.channel.ID, "key": c.keyRef(), "candidate": c.id()} {
			if state := cooling[id]; state.until > c.cooldown {
				c.cooldown = state.until
				c.reason = state.reason
				c.scope = scope
			}
		}
		active := 0
		if r := rt.rates[c.key.ID]; r != nil {
			active = r.active
		}
		g.load = (1 - float64(active)/float64(maxLoad)) * 2 / 9
		key := sampleKey(c.id(), stream)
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
		g := groups[c.key.ID]
		success := g.success / float64(g.n)
		latency := g.latency / float64(g.n)
		c.score = (success + latency + g.load) * float64(c.policy.Weight) / 100
		phase := "regular"
		if c.cooldown > now {
			phase = "cooldown_fallback"
		}
		c.breakdown = fields{"total": c.score, "success": success, "latency": latency, "load": g.load, "samples": g.samples, "liveSamples": g.live, "successSource": g.successSource, "latencySource": g.latencySource, "groupSize": g.n, "applied": len(groups) > 1, "sampledAt": now, "stream": stream, "protocol": proto, "phase": phase}
	}
	bound := rt.bindings[affinity]
	if bound.expires <= now {
		bound.id = ""
	}
	if shuffle {
		rand.Shuffle(len(pool), func(i, j int) { pool[i], pool[j] = pool[j], pool[i] })
	}
	// Cache affinity only breaks score ties within one preference tier.
	slices.SortStableFunc(pool, func(a, b candidate) int {
		if (a.cooldown > now) != (b.cooldown > now) {
			return cmp.Compare(a.cooldown, b.cooldown)
		}
		if a.rank != b.rank {
			return cmp.Compare(a.rank, b.rank)
		}
		if a.score != b.score {
			return cmp.Compare(b.score, a.score)
		}
		if a.id() == bound.id && b.id() != bound.id {
			return -1
		}
		if b.id() == bound.id && a.id() != bound.id {
			return 1
		}
		return 0
	})
}

func (c candidate) liveView(i int) fields {
	view := c.identity()
	view["score"] = c.breakdown
	view["position"] = c.rank
	view["order"] = i
	view["protocols"] = c.protocols
	return view
}
func (t *proxyTurn) startTrace(pool []candidate) {
	rt := &t.server.routing
	rt.Lock()
	defer rt.Unlock()
	rt.seq++
	l := &t.log
	regular, fallback := []fields{}, []fields{}
	for i, c := range pool {
		if c.cooldown > nowMS() {
			fallback = append(fallback, c.liveView(i))
		} else {
			regular = append(regular, c.liveView(i))
		}
	}
	t.trace = fields{"seq": rt.seq, "traceKey": newID(), "requestId": l.RequestID, "startedAt": l.CreatedAt, "updatedAt": nowMS(), "modelId": l.Alias, "clientKeyId": l.ClientKeyID, "clientKeyName": l.ClientKeyName, "protocol": l.Protocol, "stream": l.Stream, "state": "routing", "elapsedMs": 0, "bytesOut": 0, "candidates": regular, "fallbackCandidates": fallback, "attempts": []fields{}, "skipped": []fields{}}
	if len(rt.traces) >= 200 {
		rt.traces = rt.traces[1:]
	}
	rt.traces = append(rt.traces, t.trace)
	rt.changes.Add(1)
}
func (t *proxyTurn) traceAttempt(c candidate, skip string) {
	rt := &t.server.routing
	rt.Lock()
	defer rt.Unlock()
	row := c.identity()
	t.trace["updatedAt"] = nowMS()
	if skip != "" {
		row["reason"] = skip
		row["at"] = nowMS()
		t.trace["skipped"] = append(t.trace["skipped"].([]fields), row)
		return
	}
	attempts := t.trace["attempts"].([]fields)
	row["index"] = len(attempts) + 1
	row["upstreamProtocol"] = c.target
	row["startedAt"] = nowMS()
	row["state"] = "active"
	if len(attempts) > 0 {
		row["failoverFromIndex"] = len(attempts)
		row["failoverReason"] = attempts[len(attempts)-1]["errorCode"]
	}
	t.trace["attempts"] = append(attempts, row)
	t.trace["state"] = "attempting"
}
func (t *proxyTurn) endAttempt(c candidate, a logAttempt) {
	rt := &t.server.routing
	rt.Lock()
	defer rt.Unlock()
	attempts := t.trace["attempts"].([]fields)
	row := attempts[len(attempts)-1]
	state := "failed"
	if a.ErrorCode == "" {
		state = "success"
	}
	row["finishedAt"] = nowMS()
	row["state"] = state
	row["statusCode"] = a.status()
	row["errorCode"] = logValue(a.ErrorCode)
	row["elapsedMs"] = a.ElapsedMs
	row["firstTokenMs"] = logValue(a.FirstTokenMs)
	row["outputTokens"] = t.log.Usage.Output
	if a.ElapsedMs > a.FirstTokenMs {
		row["tokensPerSecond"] = float64(t.log.Usage.Output) * 1000 / float64(a.ElapsedMs-a.FirstTokenMs)
	}
	if rt.samples == nil {
		rt.samples = map[string]*sample{}
	}
	id := sampleKey(c.id(), t.log.Stream)
	v := rt.samples[id]
	if v == nil {
		v = &sample{}
		rt.samples[id] = v
	}
	if a.outcome() != "EXCLUDED" {
		if v.count >= 100 {
			v.count /= 2
			v.successes /= 2
			v.duration /= 2
			v.first /= 2
		}
		v.count++
		if a.outcome() == "SUCCESS" {
			v.successes++
		}
		v.duration += a.ElapsedMs
		v.first += a.FirstTokenMs
	}
	v.last = row
	rt.changes.Add(1)
}
func (t *proxyTurn) endTrace() {
	if t.trace == nil {
		return
	}
	rt := &t.server.routing
	rt.Lock()
	defer rt.Unlock()
	l := t.log
	state := "succeeded"
	if l.ErrorCode != "" {
		state = "failed"
	}
	if l.StatusCode == 499 {
		state = "cancelled"
	}
	for k, v := range (fields{"updatedAt": nowMS(), "finishedAt": nowMS(), "state": state, "statusCode": l.StatusCode, "errorCode": logValue(l.ErrorCode), "failureStage": logValue(l.FailureStage), "elapsedMs": l.TotalMs, "firstTokenMs": logValue(l.FirstTokenMs), "inputTokens": l.Usage.Input, "outputTokens": l.Usage.Output, "totalTokens": l.Usage.Total, "bytesOut": t.bytesOut}) {
		t.trace[k] = v
	}
	rt.changes.Add(1)
}
func (s *Server) liveRouting(w http.ResponseWriter, r *http.Request, routes map[string]*modelRoute) {
	cooling, err := s.cooldowns(r.Context())
	if err != nil {
		dbError(w, err)
		return
	}
	rt := &s.routing
	items := []fields{}
	now := nowMS()
	for id, route := range routes {
		if !route.mapped {
			continue
		}
		rt.schedule(route.pool, "", false, "", cooling, false)
		list := []fields{}
		active := 0
		var latest int64
		rt.Lock()
		for i, c := range route.pool {
			view := c.liveView(i)
			view["state"] = "idle"
			view["attempts"] = 0
			view["activeRequests"] = 0
			var last int64
			for _, stream := range []bool{false, true} {
				v := rt.samples[sampleKey(c.id(), stream)]
				if v == nil {
					continue
				}
				view["attempts"] = view["attempts"].(int) + v.count
				if at := v.last["finishedAt"].(int64); at > last {
					last = at
					view["lastUsedAt"] = at
					view["state"] = v.last["state"]
					view["lastStatusCode"] = v.last["statusCode"]
					view["lastErrorCode"] = v.last["errorCode"]
					view["lastElapsedMs"] = v.last["elapsedMs"]
					view["lastFirstTokenMs"] = v.last["firstTokenMs"]
					view["tokensPerSecond"] = v.last["tokensPerSecond"]
				}
			}
			latest = max(latest, last)
			if reason := c.selectable(); reason != "" || c.policy.Disabled {
				if reason == "" {
					reason = "route_disabled"
				}
				view["state"] = "skipped"
				view["skipReason"] = reason
			}
			if c.cooldown > now {
				view["cooldownUntil"] = c.cooldown
				view["cooldownReason"] = c.reason
				view["cooldownScope"] = c.scope
			}
			if st := rt.rates[c.key.ID]; st != nil && st.models[c.upstream] > 0 {
				view["state"] = "active"
				view["activeRequests"] = st.models[c.upstream]
				active += st.models[c.upstream]
			}
			list = append(list, view)
		}
		rt.Unlock()
		items = append(items, fields{"modelId": id, "activeRequests": active, "lastUsedAt": logValue(latest), "candidates": list})
	}
	slices.SortFunc(items, func(a, b fields) int { return cmp.Compare(a["modelId"].(string), b["modelId"].(string)) })
	rt.Lock()
	traces := []fields{}
	for i := len(rt.traces) - 1; i >= 0; i-- {
		tr := rt.traces[i]
		if tr["finishedAt"] == nil || now-tr["updatedAt"].(int64) < 300000 {
			traces = append(traces, tr)
		}
	}
	snapshot, err := json.Marshal(fields{"instanceId": rt.instance, "sampledAt": now, "activityWindowMs": 300000, "routes": items, "traces": traces})
	rt.Unlock()
	if err != nil {
		dbError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(snapshot)
}
