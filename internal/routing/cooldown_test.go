package routing

import (
	"net/http"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestSlowFirstTokenCooldownScopeAndGeneration(t *testing.T) {
	t.Setenv("TTFT_SLOW_THRESHOLD_MS", "100")
	t.Setenv("TTFT_SLOW_STREAK", "2")
	rt := New(nil)
	c := Candidate{Channel: &channel.Channel{ID: "a"}, Key: &channel.Key{ID: "first"}, Upstream: "m"}
	for i, elapsed := range []int64{101, 100, 101, 101} {
		p := rt.AcquireCooldown(c, false)
		if p == nil {
			t.Fatalf("attempt %d blocked too soon", i)
		}
		if triggered := p.RecordFirstToken(elapsed); triggered != (i == 3) {
			t.Fatalf("attempt %d triggered cooldown = %t", i, triggered)
		}
		p.Finish(requestlog.Attempt{StatusCode: http.StatusOK}, 0)
		p.Release()
	}
	states := rt.Cooldowns()
	if len(states) != 1 || states[c.ID()].Reason != "ttft_slow" {
		t.Fatalf("completion changed the slow-token cooldown: %+v", states)
	}
	if rt.AcquireCooldown(c, false) != nil {
		t.Fatal("slow candidate should be blocked")
	}
	c.Upstream = "other-model"
	if rt.AcquireCooldown(c, false) == nil {
		t.Fatal("candidate cooldown also blocked a different model")
	}
}

func TestCooldownRestoresProbeAndPersistsLatestGeneration(t *testing.T) {
	db := testdb.Open(t)
	ctx := t.Context()
	rt := New(db)
	c := Candidate{Channel: &channel.Channel{ID: "a"}, Key: &channel.Key{ID: "first"}, Upstream: "m"}
	at := time.Now().Add(-time.Minute).UnixMilli()
	if _, err := db.ExecContext(ctx, "insert into cooldown_state(state_key,consecutive_failures,cooldown_until,updated_at,reason) values($1,1,$2,$2,'rate_limited')", c.ID(), at); err != nil {
		t.Fatal(err)
	}
	if err := rt.RestoreCooldowns(ctx); err != nil {
		t.Fatal(err)
	}
	probe := rt.AcquireCooldown(c, false)
	if probe == nil || rt.AcquireCooldown(c, false) != nil || !rt.Cooldowns()[c.ID()].Probing {
		t.Fatal("expected exactly one probe for the restored cooldown")
	}
	fallback := rt.AcquireCooldown(c, true)
	fallback.Release()
	if rt.AcquireCooldown(c, false) != nil {
		t.Fatal("fallback released another attempt's probe")
	}
	probe.Release()
	probe = rt.AcquireCooldown(c, false)
	if probe == nil {
		t.Fatal("cancelled probe did not return its permit")
	}
	ok := requestlog.Attempt{StatusCode: http.StatusOK}
	fallback.Finish(ok, 0)
	if !rt.Cooldowns()[c.ID()].Probing {
		t.Fatal("stale generation cleared the new probe")
	}
	limited := requestlog.Attempt{StatusCode: http.StatusTooManyRequests, ErrorCode: "upstream_error"}
	if reason := probe.Finish(limited, 1500*time.Millisecond); reason != "rate_limited" {
		t.Fatalf("probe failure triggered %q", reason)
	}
	probe.Release()
	state := rt.Cooldowns()[c.ID()]
	rt.flushCooldownWrites(ctx)
	var until int64
	var failures int
	if err := db.QueryRowContext(ctx, "select cooldown_until,consecutive_failures from cooldown_state where state_key=$1", c.ID()).Scan(&until, &failures); err != nil || until != state.Until || failures != 2 {
		t.Fatalf("persisted cooldown until=%d failures=%d, want until=%d failures=2 (%v)", until, failures, state.Until, err)
	}
	if err := rt.ClearCooldown(ctx, c.Channel.ID, c.Key.ID, c.Upstream); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRowContext(ctx, "select count(*) from cooldown_state where state_key=$1", c.ID()).Scan(&count); err != nil || count != 0 || len(rt.Cooldowns()) != 0 {
		t.Fatalf("cooldown remained after clear: rows=%d state=%+v (%v)", count, rt.Cooldowns(), err)
	}
}
