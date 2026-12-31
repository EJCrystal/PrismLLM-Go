package keypolicy

import (
	"context"
	"testing"
	"testing/synctest"
	"time"
)

func TestWaitForSuccessImmediateResults(t *testing.T) {
	success := &pendingOutcome{}
	failure := &pendingOutcome{outcomeEvent: outcomeEvent{Signal: outcomeSignal{ErrorCode: "upstream_error"}}}
	for _, tc := range []struct {
		name    string
		jobs    []*pendingOutcome
		blocked bool
		want    string
	}{
		{name: "empty"},
		{name: "zero budget", jobs: []*pendingOutcome{success}, want: "timeout"},
		{name: "failure pending", jobs: []*pendingOutcome{success, failure}, want: "failure_pending"},
		{name: "database unavailable", jobs: []*pendingOutcome{failure}, blocked: true, want: "database_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			j := &outcomeJournal{keys: map[string]*outcomeKey{"key": {jobs: tc.jobs, databaseBlocked: tc.blocked}}}
			s := &Service{journal: j}
			if got := s.WaitForSuccess(t.Context(), "key", 0); got != tc.want {
				t.Errorf("wait result %q, want %q", got, tc.want)
			}
		})
	}
}

func TestWaitForSuccessNotifications(t *testing.T) {
	for _, result := range []string{"confirmed", "failure_pending", "database_unavailable", "timeout", "deadline exceeded", "cancelled"} {
		t.Run(result, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				key := &outcomeKey{jobs: []*pendingOutcome{{}}}
				j := &outcomeJournal{keys: map[string]*outcomeKey{"key": key}}
				s := &Service{journal: j}
				ctx := t.Context()
				if result == "deadline exceeded" {
					var cancelDeadline context.CancelFunc
					ctx, cancelDeadline = context.WithTimeout(ctx, 10*time.Millisecond)
					defer cancelDeadline()
				}
				ctx, cancel := context.WithCancel(ctx)
				defer cancel()
				waiting := make(chan string, 1)
				go func() { waiting <- s.WaitForSuccess(ctx, "key", 150*time.Millisecond) }()
				synctest.Wait()

				want := result
				j.mu.Lock()
				switch result {
				case "confirmed":
					key.jobs = nil
				case "failure_pending":
					key.jobs = append(key.jobs, &pendingOutcome{outcomeEvent: outcomeEvent{Signal: outcomeSignal{ErrorCode: "upstream_error"}}})
				case "database_unavailable":
					key.databaseBlocked = true
				case "deadline exceeded":
					want = "timeout"
				case "cancelled":
					cancel()
					want = ""
				}
				key.notify()
				// A fresh successful outcome can enter before the waiter resumes.
				key.jobs = []*pendingOutcome{{}}
				key.databaseBlocked = false
				key.notify()
				j.mu.Unlock()
				if got := <-waiting; got != want {
					t.Errorf("wait result %q, want %q", got, want)
				}
			})
		})
	}
}
