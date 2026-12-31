package routing

import (
	"maps"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

type sample struct {
	count, successes int
	duration, first  int64
	last             fields
}

// Trace tracks a request as it moves through candidates. Only the live view is
// retained by the router, so the request body is released with the caller.
type Trace struct {
	router *Router
	entry  *requestlog.Entry
	view   fields
}

func (rt *Router) StartTrace(pool []Candidate, entry *requestlog.Entry) *Trace {
	now := time.Now().UnixMilli()
	regular, fallback := []fields{}, []fields{}
	for i, c := range pool {
		if c.Cooldown.Blocked(now) {
			fallback = append(fallback, c.liveView(i))
		} else {
			regular = append(regular, c.liveView(i))
		}
	}
	view := fields{
		"traceKey": store.NewID(), "requestId": entry.RequestID,
		"startedAt": entry.CreatedAt, "updatedAt": now, "modelId": entry.Alias,
		"clientKeyId": entry.ClientKeyID, "clientKeyName": entry.ClientKeyName,
		"protocol": entry.Protocol, "stream": entry.Stream, "state": "routing",
		"elapsedMs": 0, "bytesOut": 0, "candidates": regular, "fallbackCandidates": fallback,
		"attempts": []fields{}, "skipped": []fields{},
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	rt.seq++
	view["seq"] = rt.seq
	if len(rt.traces) >= 200 {
		rt.traces = rt.traces[1:]
	}
	rt.traces = append(rt.traces, view)
	rt.changes.Add(1)
	return &Trace{router: rt, entry: entry, view: view}
}

// SetCooldownFallback publishes the candidates eligible for the fallback pass.
func (t *Trace) SetCooldownFallback(pool []Candidate) {
	fallback := make([]fields, 0, len(pool))
	for i, c := range pool {
		c.breakdown = maps.Clone(c.breakdown)
		c.breakdown["phase"] = "cooldown_fallback"
		fallback = append(fallback, c.liveView(i))
	}
	t.router.mu.Lock()
	defer t.router.mu.Unlock()
	t.view["fallbackCandidates"] = fallback
	t.view["updatedAt"] = time.Now().UnixMilli()
	t.router.changes.Add(1)
}

// Attempt records a skipped candidate or starts a new upstream attempt.
func (t *Trace) Attempt(c Candidate, skip string) {
	t.router.mu.Lock()
	defer t.router.mu.Unlock()
	row := c.identity()
	now := time.Now().UnixMilli()
	t.view["updatedAt"] = now
	if skip != "" {
		row["reason"] = skip
		row["at"] = now
		t.view["skipped"] = append(t.view["skipped"].([]fields), row)
		t.router.changes.Add(1)
		return
	}
	attempts := t.view["attempts"].([]fields)
	row["index"] = len(attempts) + 1
	row["upstreamProtocol"] = c.Target
	row["startedAt"] = now
	row["state"] = "active"
	if len(attempts) > 0 {
		row["failoverFromIndex"] = len(attempts)
		row["failoverReason"] = attempts[len(attempts)-1]["errorCode"]
	}
	t.view["attempts"] = append(attempts, row)
	t.view["state"] = "attempting"
}

// FirstToken publishes the request and attempt latencies while streaming.
func (t *Trace) FirstToken(requestMs, attemptMs int64) {
	rt := t.router
	rt.mu.Lock()
	defer rt.mu.Unlock()
	t.view["firstTokenMs"] = requestMs
	t.view["updatedAt"] = time.Now().UnixMilli()
	attempts := t.view["attempts"].([]fields)
	attempts[len(attempts)-1]["firstTokenMs"] = attemptMs
	rt.changes.Add(1)
}

// EndAttempt publishes the upstream result and refreshes its scheduling sample.
func (t *Trace) EndAttempt(c Candidate, a requestlog.Attempt) {
	rt := t.router
	rt.mu.Lock()
	defer rt.mu.Unlock()
	attempts := t.view["attempts"].([]fields)
	row := attempts[len(attempts)-1]
	state := "failed"
	if a.ErrorCode == "" {
		state = "success"
	}
	row["finishedAt"] = time.Now().UnixMilli()
	row["state"] = state
	row["statusCode"] = a.Status()
	row["errorCode"] = store.Nullable(a.ErrorCode)
	row["elapsedMs"] = a.ElapsedMs
	row["firstTokenMs"] = store.Nullable(a.FirstTokenMs)
	row["outputTokens"] = t.entry.Usage.Output
	if a.ElapsedMs > a.FirstTokenMs {
		row["tokensPerSecond"] = float64(t.entry.Usage.Output) * 1000 / float64(a.ElapsedMs-a.FirstTokenMs)
	}
	id := sampleKey(c.ID(), t.entry.Stream)
	v := rt.samples[id]
	if v == nil {
		v = &sample{}
		rt.samples[id] = v
	}
	if outcome := a.Outcome(); outcome != "EXCLUDED" {
		if v.count >= 100 {
			v.count /= 2
			v.successes /= 2
			v.duration /= 2
			v.first /= 2
		}
		v.count++
		if outcome == "SUCCESS" {
			v.successes++
		}
		v.duration += a.ElapsedMs
		v.first += a.FirstTokenMs
	}
	v.last = row
	rt.changes.Add(1)
}

// ReplayChatAttempt updates the final live attempt without sampling it again.
func (t *Trace) ReplayChatAttempt(a requestlog.Attempt) {
	rt := t.router
	rt.mu.Lock()
	defer rt.mu.Unlock()
	attempts := t.view["attempts"].([]fields)
	if len(attempts) == 0 {
		return
	}
	attempts[len(attempts)-1]["errorCode"] = a.ErrorCode
	rt.changes.Add(1)
}

// End finalizes a trace. A request rejected before routing has a nil trace.
func (t *Trace) End(bytesOut int64) {
	if t == nil {
		return
	}
	t.router.mu.Lock()
	defer t.router.mu.Unlock()
	entry := t.entry
	state := "succeeded"
	if entry.ErrorCode != "" {
		state = "failed"
	}
	if entry.StatusCode == 499 {
		state = "cancelled"
	}
	now := time.Now().UnixMilli()
	t.view["updatedAt"] = now
	t.view["finishedAt"] = now
	t.view["state"] = state
	t.view["statusCode"] = entry.StatusCode
	t.view["errorCode"] = store.Nullable(entry.ErrorCode)
	t.view["failureStage"] = store.Nullable(entry.FailureStage)
	t.view["elapsedMs"] = entry.TotalMs
	t.view["firstTokenMs"] = store.Nullable(entry.FirstTokenMs)
	t.view["inputTokens"] = entry.Usage.Input
	t.view["outputTokens"] = entry.Usage.Output
	t.view["totalTokens"] = entry.Usage.Total
	t.view["bytesOut"] = bytesOut
	t.router.changes.Add(1)
}
