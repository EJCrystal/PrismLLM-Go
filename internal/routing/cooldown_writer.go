package routing

import (
	"context"
	"log"
	"maps"
	"slices"
	"time"
)

const cooldownWriteTimeout = 5 * time.Second

type cooldownWrite struct {
	state cooldownState
	at    int64
}

// enqueueCooldownWrite is called with cooldownMu held. Each key retains its latest change.
func (rt *Router) enqueueCooldownWrite(key string, state cooldownState, at int64) {
	rt.cooldownPending[key] = cooldownWrite{state: state, at: at}
	rt.signalCooldownWrites()
}

func (rt *Router) signalCooldownWrites() {
	select {
	case rt.cooldownSignal <- struct{}{}:
	default:
	}
}

// RunCooldownWrites persists changes outside the admission path and flushes on shutdown.
func (rt *Router) RunCooldownWrites(ctx context.Context) {
	retry := time.NewTicker(time.Second)
	defer retry.Stop()
	for ctx.Err() == nil {
		select {
		case <-ctx.Done():
		case <-rt.cooldownSignal:
			rt.flushCooldownWrites(ctx)
		case <-retry.C:
			rt.flushCooldownWrites(ctx)
		}
	}
	flush, cancel := context.WithTimeout(context.WithoutCancel(ctx), cooldownWriteTimeout)
	defer cancel()
	for flush.Err() == nil {
		active := rt.flushCooldownWrites(flush)
		if active == nil {
			return
		}
		select {
		case <-active:
		case <-flush.Done():
		}
	}
}

// flushCooldownWrites returns the completion signal of a skipped in-flight write, if any.
func (rt *Router) flushCooldownWrites(ctx context.Context) <-chan struct{} {
	rt.cooldownMu.Lock()
	keys := slices.Collect(maps.Keys(rt.cooldownPending))
	rt.cooldownMu.Unlock()
	if len(keys) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, cooldownWriteTimeout)
	defer cancel()
	var skipped <-chan struct{}
	for _, key := range keys {
		if ctx.Err() != nil {
			break
		}
		rt.cooldownMu.Lock()
		change, pending := rt.cooldownPending[key]
		active := rt.cooldownInFlight[key]
		if !pending || active != nil {
			rt.cooldownMu.Unlock()
			if pending {
				skipped = active
			}
			continue
		}
		done := make(chan struct{})
		rt.cooldownInFlight[key] = done
		rt.cooldownMu.Unlock()

		err := rt.writeCooldown(ctx, key, change)
		if err != nil {
			log.Printf("persist cooldown state %q: %v", key, err)
		}
		rt.completeCooldownWrite(key, change, err == nil)
		close(done)
	}
	return skipped
}

func (rt *Router) writeCooldown(ctx context.Context, key string, change cooldownWrite) error {
	state := change.state
	if state.Until == 0 {
		_, err := rt.db.ExecContext(ctx, "delete from cooldown_state where state_key=$1", key)
		return err
	}
	_, err := rt.db.ExecContext(ctx,
		"insert into cooldown_state(state_key,consecutive_failures,cooldown_until,updated_at,reason) values($1,$2,$3,$4,$5) "+
			"on conflict(state_key) do update set consecutive_failures=$2,cooldown_until=$3,updated_at=$4,reason=$5",
		key, state.failures, state.Until, change.at, state.Reason)
	return err
}

// clearCooldownWrites reserves only the requested keys, then removes their snapshots in one SQL statement.
func (rt *Router) clearCooldownWrites(ctx context.Context, changes map[string]cooldownWrite) error {
	ctx, cancel := context.WithTimeout(ctx, cooldownWriteTimeout)
	defer cancel()
	for ctx.Err() == nil {
		rt.cooldownMu.Lock()
		var active chan struct{}
		for key := range changes {
			if active = rt.cooldownInFlight[key]; active != nil {
				break
			}
		}
		if active != nil {
			rt.cooldownMu.Unlock()
			select {
			case <-active:
			case <-ctx.Done():
			}
			continue
		}
		done := make(chan struct{})
		keys := make([]string, 0, len(changes))
		for key, change := range changes {
			// A cooldown rearmed after this clear owns the pending write.
			if rt.cooldownPending[key] == change {
				rt.cooldownInFlight[key] = done
				keys = append(keys, key)
			}
		}
		rt.cooldownMu.Unlock()
		if len(keys) == 0 {
			return nil
		}
		_, err := rt.db.ExecContext(ctx, "delete from cooldown_state where state_key=any($1)", keys)
		for _, key := range keys {
			rt.completeCooldownWrite(key, changes[key], err == nil)
		}
		close(done)
		return err
	}
	return ctx.Err()
}

func (rt *Router) completeCooldownWrite(key string, change cooldownWrite, success bool) {
	rt.cooldownMu.Lock()
	defer rt.cooldownMu.Unlock()
	delete(rt.cooldownInFlight, key)
	if pending, ok := rt.cooldownPending[key]; ok {
		if pending != change {
			// A worker may have consumed this update's signal while the key was reserved.
			rt.signalCooldownWrites()
		} else if success {
			delete(rt.cooldownPending, key)
		}
	}
}
