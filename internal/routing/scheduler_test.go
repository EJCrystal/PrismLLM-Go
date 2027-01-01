package routing

import (
	"math"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestQualityPrecedesOccupancyAndAliasesStayTogether(t *testing.T) {
	rt := New(nil)
	ch := &channel.Channel{ID: "a"}
	a, b := &channel.Key{ID: "first"}, &channel.Key{ID: "second"}
	pool := []Candidate{
		{Channel: ch, Key: a, Upstream: "m", Policy: Policy{Weight: 100}},
		{Channel: ch, Key: b, Upstream: "m", Policy: Policy{Weight: 80}},
		{Channel: ch, Key: a, Upstream: "n", Policy: Policy{Weight: 100}},
	}
	rt.rates[a.ID] = &rateState{active: 1}
	rt.Schedule(pool, "chat", false, "", nil)
	if pool[0].Key != a || pool[1].Key != a || pool[0].score != 0.5 || pool[2].score != 0.4 || pool[2].breakdown["reason"] != "cold_start" {
		t.Fatalf("weighted ordering = %+v", pool)
	}
	pool[2].Policy.Weight = 100
	rt.Schedule(pool, "chat", false, "", nil)
	if pool[0].Key != b || pool[1].Upstream != "m" || pool[2].Upstream != "n" {
		t.Fatalf("tied ordering = %+v", pool)
	}
}

func TestSchedulingSampleWindowAndEWMA(t *testing.T) {
	now := time.Now().UnixMilli()
	v := &sample{}
	for i := range 4 {
		v.record(requestlog.Attempt{StatusCode: 200, ElapsedMs: 100, FirstTokenMs: 50}, i%2 == 0, now)
	}
	v.record(requestlog.Attempt{StatusCode: 503, ElapsedMs: 9000, FirstTokenMs: 6000}, true, now)
	if v.count != 5 || math.Abs(v.success-0.63616) > 1e-12 || v.first != 50 || v.duration != 100 {
		t.Fatalf("live sample = %+v", v)
	}
	next := now + statsWindow.Milliseconds() + 1
	v.record(requestlog.Attempt{ErrorCode: "client_cancelled"}, true, next)
	c := Candidate{Channel: &channel.Channel{ID: "channel"}, Key: &channel.Key{ID: "key"}, Upstream: "m"}
	rt := New(nil)
	rt.samples[c.ID()] = v
	if _, live := rt.candidateStats(c, next); live.count != 0 {
		t.Fatalf("expired live sample = %+v", live)
	}
	v.record(requestlog.Attempt{StatusCode: 200, ElapsedMs: 160}, false, next)
	if v.count != 1 || v.first != 0 || v.duration != 160 || math.Abs(v.success-0.6) > 1e-12 {
		t.Fatalf("new live window = %+v", v)
	}
}

func TestRoutingHistoryCombinesModesAndIgnoresFailedLatency(t *testing.T) {
	db := testdb.Open(t)
	_, err := db.ExecContext(t.Context(), `with log as (
		insert into request_logs(request_id,alias,protocol,status_code,total_ms,created_at)
		values ('history','m','chat',200,1000,$1) returning id
	)
	insert into request_attempts(log_id,attempt_index,channel_id,channel_key_id,upstream_model,stream,outcome,first_token_ms,elapsed_ms,created_at)
	select id,i,'channel','key','m',i%2=0,case when i<=18 then 'SUCCESS' else 'FAILURE' end,
		case when i<=18 then 40 else 9000 end,case when i<=18 then 80 else 9000 end,$1
	from log cross join generate_series(1,24) i`, time.Now().UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	rt := New(db)
	if err := rt.loadHistory(t.Context()); err != nil {
		t.Fatal(err)
	}
	v := rt.history[candidateID("channel", "key", "m")]
	if v.count != 24 || v.success != 0.75 || v.first != 40 || v.duration != 80 {
		t.Fatalf("history = %+v", v)
	}
}

func TestScheduleSharesCooldownWithHealthAndHonorsAffinityAfterRecovery(t *testing.T) {
	t.Setenv("ROUTING_AFFINITY_TTL_MS", "60000")
	rt := New(nil)
	pool := []Candidate{
		{Channel: &channel.Channel{ID: "a"}, Key: &channel.Key{ID: "first"}, Upstream: "m", Policy: Policy{Weight: 100}},
		{Channel: &channel.Channel{ID: "b"}, Key: &channel.Key{ID: "second"}, Upstream: "m", Policy: Policy{Weight: 100}},
	}
	rt.RecordAffinity("session", 0, pool[0], true)
	now := time.Now().UnixMilli()
	cooling := map[string]Cooldown{
		"ch:a":         {Until: now + 60000},
		"key:a:first":  {Until: now + 60000, Reason: "auth_failure"},
		"kc:a:first:m": {Until: now + 30000, Reason: "rate_limited"},
		"ch:b":         {Until: now},
	}
	cd, scope := EffectiveCooldown(cooling, now, "a", "first", "m")
	if cd != cooling["key:a:first"] || scope != "key" {
		t.Fatalf("effective cooldown = %v, scope = %q", cd, scope)
	}
	rt.Schedule(pool, "chat", false, "session", cooling)
	if pool[0].Channel.ID != "b" || pool[0].Cooldown.Until != 0 || pool[1].Cooldown != cd || pool[1].scope != scope {
		t.Fatalf("cooldown ordering = %+v", pool)
	}
	rt.Schedule(pool, "chat", false, "session", nil)
	if pool[0].Channel.ID != "a" || pool[0].Cooldown.Until != 0 {
		t.Fatalf("recovered ordering = %+v", pool)
	}
}

func TestTraceUsesCurrentRequestOutcomeAfterFailover(t *testing.T) {
	rt := New(nil)
	first := Candidate{Channel: &channel.Channel{ID: "a"}, Key: &channel.Key{ID: "first"}, Upstream: "m"}
	second := Candidate{Channel: &channel.Channel{ID: "b"}, Key: &channel.Key{ID: "second"}, Upstream: "m"}
	entry := &requestlog.Entry{Stream: true}
	trace := rt.StartTrace([]Candidate{first, second}, entry)
	trace.Attempt(first, "")
	trace.EndAttempt(first, requestlog.Attempt{StatusCode: 503, ErrorCode: "upstream_error"})
	trace.Attempt(second, "")
	entry.Usage.Output = 5
	entry.StatusCode = 200
	trace.EndAttempt(second, requestlog.Attempt{StatusCode: 200, ElapsedMs: 120, FirstTokenMs: 20})
	trace.End(123)

	view := rt.traces[0]
	if view["state"] != "succeeded" || view["statusCode"] != 200 || view["bytesOut"] != int64(123) {
		t.Fatalf("completed trace = %+v", view)
	}
	attempts := view["attempts"].([]fields)
	if len(attempts) != 2 || attempts[1]["failoverReason"] != "upstream_error" || attempts[1]["tokensPerSecond"] != 50.0 {
		t.Fatalf("failover attempts = %+v", attempts)
	}
}
