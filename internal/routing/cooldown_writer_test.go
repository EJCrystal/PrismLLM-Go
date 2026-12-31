package routing

import (
	"context"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestCooldownWriterRetriesFailedUpsertAndDelete(t *testing.T) {
	db := testdb.Open(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	rt := New(db)
	at := time.Now().UnixMilli()
	until := at + time.Minute.Milliseconds()
	if _, err := db.ExecContext(ctx, "insert into cooldown_state(state_key,consecutive_failures,cooldown_until,updated_at,reason) values('ch:cleared',1,$1,$2,'transient')", until, at); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "alter table cooldown_state rename to unavailable_cooldown_state"); err != nil {
		t.Fatal(err)
	}
	rt.cooldownMu.Lock()
	rt.enqueueCooldownWrite("ch:new", cooldownState{Cooldown: Cooldown{Until: until, Reason: "rate_limited"}, failures: 2}, at)
	rt.enqueueCooldownWrite("ch:cleared", cooldownState{}, at)
	rt.cooldownMu.Unlock()
	// Consume the enqueue signal so recovery must come from the retry timer.
	<-rt.cooldownSignal
	rt.flushCooldownWrites(ctx)
	if got := len(rt.cooldownPending); got != 2 {
		t.Fatalf("pending after write failure = %d, want 2", got)
	}
	if _, err := db.ExecContext(ctx, "alter table unavailable_cooldown_state rename to cooldown_state"); err != nil {
		t.Fatal(err)
	}
	worker, stop := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.RunCooldownWrites(worker)
	}()
	defer func() {
		stop()
		<-done
	}()
	poll := time.NewTicker(20 * time.Millisecond)
	defer poll.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("timed out waiting for the cooldown writer to retry")
		case <-poll.C:
			rt.cooldownMu.Lock()
			remaining := len(rt.cooldownPending)
			rt.cooldownMu.Unlock()
			if remaining == 0 {
				var count int
				var written bool
				err := db.QueryRowContext(ctx, "select count(*), coalesce(bool_or(state_key='ch:new' and cooldown_until=$1 and consecutive_failures=2 and reason='rate_limited'),false) from cooldown_state", until).Scan(&count, &written)
				if err != nil || count != 1 || !written {
					t.Fatalf("snapshot after retry: rows=%d new_state=%t (%v)", count, written, err)
				}
				return
			}
		}
	}
}

func TestClearCooldownDoesNotWaitForAnotherKey(t *testing.T) {
	db := testdb.Open(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	rt := New(db)
	at := time.Now().UnixMilli()
	until := at + time.Minute.Milliseconds()
	if _, err := db.ExecContext(ctx, "insert into cooldown_state(state_key,consecutive_failures,cooldown_until,updated_at,reason) values('ch:slow',1,$1,$2,'transient'),('ch:clear',1,$1,$2,'transient')", until, at); err != nil {
		t.Fatal(err)
	}
	if err := rt.RestoreCooldowns(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var key string
	if err := tx.QueryRowContext(ctx, "select state_key from cooldown_state where state_key='ch:slow' for update").Scan(&key); err != nil {
		t.Fatal(err)
	}

	rt.cooldownMu.Lock()
	rt.startCooldown("ch:slow", rt.cooldowns["ch:slow"], "transient", 120_000)
	rt.cooldownMu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.flushCooldownWrites(ctx)
	}()
	waitForCooldownWrite(t, ctx, rt, "ch:slow")

	clear, stop := context.WithTimeout(ctx, 2*time.Second)
	defer stop()
	if err := rt.ClearCooldown(clear, "clear", "", ""); err != nil {
		t.Fatalf("clear while another key is blocked: %v", err)
	}
	var removed bool
	if err := db.QueryRowContext(clear, "select not exists (select 1 from cooldown_state where state_key='ch:clear')").Scan(&removed); err != nil || !removed {
		t.Fatalf("unrelated cooldown cleared = %t (%v)", removed, err)
	}
	select {
	case <-done:
		t.Fatal("the slow write completed before its lock was released")
	default:
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	<-done
}

func TestCooldownWriterPersistsNewStateAfterBlockedClear(t *testing.T) {
	db := testdb.Open(t)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	rt := New(db)
	at := time.Now().UnixMilli()
	if _, err := db.ExecContext(ctx, "insert into cooldown_state(state_key,consecutive_failures,cooldown_until,updated_at,reason) values('ch:target',1,$1,$2,'transient')", at+60_000, at); err != nil {
		t.Fatal(err)
	}
	if err := rt.RestoreCooldowns(ctx); err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	var key string
	if err := tx.QueryRowContext(ctx, "select state_key from cooldown_state where state_key='ch:target' for update").Scan(&key); err != nil {
		t.Fatal(err)
	}

	cleared := make(chan error, 1)
	go func() { cleared <- rt.ClearCooldown(ctx, "target", "", "") }()
	waitForCooldownWrite(t, ctx, rt, "ch:target")
	rt.cooldownMu.Lock()
	rt.startCooldown("ch:target", rt.cooldowns["ch:target"], "rate_limited", 120_000)
	until := rt.cooldowns["ch:target"].Until
	rt.cooldownMu.Unlock()
	flush, stopFlush := context.WithTimeout(ctx, 2*time.Second)
	defer stopFlush()
	if skipped := rt.flushCooldownWrites(flush); skipped == nil {
		t.Fatal("the worker attempted to write through an active clear")
	}
	// Start shutdown while the manual delete is blocked. The final flush must wait
	// for that delete before persisting the newer state for the same key.
	worker, stop := context.WithCancel(ctx)
	stop()
	done := make(chan struct{})
	go func() {
		defer close(done)
		rt.RunCooldownWrites(worker)
	}()
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-cleared; err != nil {
		t.Fatal(err)
	}
	<-done
	var written int64
	var reason string
	err = db.QueryRowContext(ctx, "select cooldown_until, reason from cooldown_state where state_key='ch:target'").Scan(&written, &reason)
	if err != nil || written != until || reason != "rate_limited" {
		t.Fatalf("persisted state = (%d, %q), want (%d, rate_limited): %v", written, reason, until, err)
	}
}

func waitForCooldownWrite(t *testing.T, ctx context.Context, rt *Router, key string) {
	t.Helper()
	poll := time.NewTicker(5 * time.Millisecond)
	defer poll.Stop()
	for {
		rt.cooldownMu.Lock()
		active := rt.cooldownInFlight[key] != nil
		rt.cooldownMu.Unlock()
		if active {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatalf("timed out waiting for an active cooldown write on %q", key)
		case <-poll.C:
		}
	}
}
