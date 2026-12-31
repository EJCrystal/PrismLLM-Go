package routing

import (
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
)

func TestScheduleSharesCooldownWithHealthAndHonorsAffinityAfterRecovery(t *testing.T) {
	t.Setenv("ROUTING_AFFINITY_TTL_MS", "60000")
	rt := New(nil)
	pool := []Candidate{
		{Channel: &channel.Channel{ID: "a"}, Key: &channel.Key{ID: "first"}, Upstream: "m", Policy: Policy{Weight: 100}},
		{Channel: &channel.Channel{ID: "b"}, Key: &channel.Key{ID: "second"}, Upstream: "m", Policy: Policy{Weight: 100}},
	}
	rt.Remember("session", pool[0].ID())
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
	rt.Schedule(pool, "chat", false, "session", cooling, false)
	if pool[0].Channel.ID != "b" || pool[0].Cooldown.Until != 0 || pool[1].Cooldown != cd || pool[1].scope != scope {
		t.Fatalf("cooldown ordering = %+v", pool)
	}
	rt.Schedule(pool, "chat", false, "session", nil, false)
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
