package routing

import (
	"sync"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
)

// TestConcurrentAffinitySelectionsShareOneVersion covers the first-request race
// with opposite catalog orders, matching Kotlin's putIfAbsent home selection.
func TestConcurrentAffinitySelectionsShareOneVersion(t *testing.T) {
	t.Setenv("ROUTING_AFFINITY_TTL_MS", "60000")
	rt := New(nil)
	first, second := affinityCandidates()
	type selection struct {
		id      string
		version uint64
	}
	start := make(chan struct{})
	results := make(chan selection, 2)
	for _, pool := range [][]Candidate{{first, second}, {second, first}} {
		go func() {
			<-start
			version := rt.Schedule(pool, "responses", false, "session", nil)
			results <- selection{pool[0].KeyRef(), version}
		}()
	}
	close(start)
	left, right := <-results, <-results
	if left.version == 0 || left != right {
		t.Fatalf("concurrent selections disagreed on the home: %+v, %+v", left, right)
	}
}

// TestLateAffinityOutcomesCannotReplaceOrDeleteNewHome completes an older
// success and failure only after another request has installed a newer binding.
func TestLateAffinityOutcomesCannotReplaceOrDeleteNewHome(t *testing.T) {
	t.Setenv("ROUTING_AFFINITY_TTL_MS", "60000")
	rt := New(nil)
	first, second := affinityCandidates()
	oldVersion := rt.Schedule([]Candidate{first, second}, "responses", false, "session", nil)
	// A single available candidate must still observe the version it may update.
	if version := rt.Schedule([]Candidate{second}, "responses", false, "session", nil); version != oldVersion {
		t.Fatalf("single-candidate selection lost the observed version: %d != %d", version, oldVersion)
	}
	rt.RecordAffinity("session", oldVersion, second, true)
	current := affinitySnapshot(rt, "session")
	if current.id != second.KeyRef() || current.version <= oldVersion {
		t.Fatalf("fallback did not install a new binding: %+v", current)
	}
	var completed sync.WaitGroup
	completed.Add(2)
	go func() {
		defer completed.Done()
		rt.RecordAffinity("session", oldVersion, first, true)
	}()
	go func() {
		defer completed.Done()
		// Even failure of the same credential cannot retire a newer version.
		rt.RecordAffinity("session", oldVersion, second, false)
	}()
	completed.Wait()
	if actual := affinitySnapshot(rt, "session"); actual != current {
		t.Fatalf("late outcomes changed the newer home: got %+v, want %+v", actual, current)
	}
	rt.RecordAffinity("session", current.version, second, false)
	if actual := affinitySnapshot(rt, "session"); actual.id != "" {
		t.Fatalf("the current owner could not invalidate its failed home: %+v", actual)
	}
}

// TestExpiredAffinityLeaseCreatesANewVersion protects a refreshed binding even
// when expiration selects the same credential as the previous lease.
func TestExpiredAffinityLeaseCreatesANewVersion(t *testing.T) {
	t.Setenv("ROUTING_AFFINITY_TTL_MS", "60000")
	rt := New(nil)
	first, second := affinityCandidates()
	oldVersion := rt.Schedule([]Candidate{first, second}, "responses", false, "session", nil)
	rt.mu.Lock()
	expired := rt.bindings["session"]
	expired.expires = time.Now().UnixMilli() - 1
	rt.bindings["session"] = expired
	rt.mu.Unlock()
	version := rt.Schedule([]Candidate{first, second}, "responses", false, "session", nil)
	if version <= oldVersion {
		t.Fatalf("renewed lease reused an expired version: %d <= %d", version, oldVersion)
	}
	current := affinitySnapshot(rt, "session")
	rt.RecordAffinity("session", oldVersion, second, true)
	rt.RecordAffinity("session", oldVersion, first, false)
	if actual := affinitySnapshot(rt, "session"); actual != current {
		t.Fatalf("expired lease changed a new binding: got %+v, want %+v", actual, current)
	}
}

// affinityCandidates supplies equally weighted alternatives without database state.
func affinityCandidates() (Candidate, Candidate) {
	return Candidate{Channel: &channel.Channel{ID: "a"}, Key: &channel.Key{ID: "first"}, Upstream: "model", Policy: Policy{Weight: 100}},
		Candidate{Channel: &channel.Channel{ID: "b"}, Key: &channel.Key{ID: "second"}, Upstream: "model", Policy: Policy{Weight: 100}}
}

// affinitySnapshot reads a binding while respecting the router's concurrency guard.
func affinitySnapshot(rt *Router, key string) affinityBinding {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	return rt.bindings[key]
}
