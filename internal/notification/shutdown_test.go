package notification

import (
	"context"
	"database/sql"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/health"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

// TestShutdownDrainsQueuedObservations verifies that process cancellation does
// not discard already accepted attempt outcomes before they reach PostgreSQL.
func TestShutdownDrainsQueuedObservations(t *testing.T) {
	s, db := shutdownService(t)
	for range 5 {
		s.Observe(requestlog.Attempt{ChannelID: "channel", ChannelKeyID: "key", UpstreamModel: "model", StatusCode: 500})
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.Run(ctx)
	if pending := len(s.queue.observations); pending != 0 {
		t.Fatalf("shutdown left %d accepted observations in memory", pending)
	}
	var failures int
	if err := db.QueryRowContext(t.Context(), "select consecutive_failures from notification_alert_states where kind='streak'").Scan(&failures); err != nil || failures != 5 {
		t.Fatalf("queued outcomes were not drained: failures=%d, err=%v", failures, err)
	}
}

// TestShutdownBoundsAnObservationAlreadyInATransaction holds the settings row
// locked while Run starts processing, then verifies cancellation bounds the
// existing transaction as well as the subsequent drain loop.
func TestShutdownBoundsAnObservationAlreadyInATransaction(t *testing.T) {
	s, db := shutdownService(t)
	blocker, err := db.BeginTx(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback()
	if _, err := blocker.ExecContext(t.Context(), "select id from notification_settings where id=1 for update"); err != nil {
		t.Fatal(err)
	}
	s.Observe(requestlog.Attempt{ChannelID: "channel", ChannelKeyID: "key", UpstreamModel: "model", StatusCode: 500})
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan struct{})
	go func() {
		s.Run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		blocker.Rollback()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Error("notification worker did not stop after the test released the lock")
		}
	})
	for deadline := time.Now().Add(5 * time.Second); ; {
		var waiting bool
		err = db.QueryRowContext(t.Context(), `select exists(
		 select from pg_locks where relation='notification_settings'::regclass
		 and locktype='tuple' and not granted
		) or exists(
		 select from pg_stat_activity where query=$1 and wait_event_type='Lock'
		)`, readSettings+" for update").Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if len(s.queue.observations) == 0 && waiting {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("observation did not enter the locked transaction")
		}
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("shutdown exceeded its observation drain deadline")
	}
	if err := blocker.Rollback(); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRowContext(t.Context(), "select count(*) from notification_alert_states").Scan(&count); err != nil || count != 0 {
		t.Fatalf("cancelled transaction left partial alert state: count=%d, err=%v", count, err)
	}
}

// shutdownService starts with an enabled queue and no delivery destinations,
// keeping shutdown tests independent of external notification services.
func shutdownService(t *testing.T) (*Service, *sql.DB) {
	t.Helper()
	db := testdb.Open(t)
	cfg := settings{Enabled: true, Threshold: 100, Updated: 1}
	if _, err := db.ExecContext(t.Context(), "update notification_settings set enabled=true,consecutive_failure_threshold=100,updated_at=1 where id=1"); err != nil {
		t.Fatal(err)
	}
	s := New(db, nil, func(context.Context) (map[string]health.Snapshot, error) {
		return map[string]health.Snapshot{}, nil
	})
	s.queue.configure(cfg)
	return s, db
}
