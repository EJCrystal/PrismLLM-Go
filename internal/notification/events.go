package notification

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"sync"
	"time"
	"unicode/utf16"

	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/health"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

type event struct {
	Schema      int             `json:"schemaVersion"`
	ID          string          `json:"eventId"`
	Type        string          `json:"eventType"`
	Occurred    int64           `json:"occurredAt"`
	Severity    string          `json:"severity"`
	ChannelID   string          `json:"channelId,omitempty"`
	ChannelName string          `json:"channelName,omitempty"`
	KeyID       string          `json:"credentialId,omitempty"`
	KeyName     string          `json:"credentialName,omitempty"`
	Model       string          `json:"upstreamModel,omitempty"`
	Previous    string          `json:"previousState,omitempty"`
	State       string          `json:"state,omitempty"`
	Reason      string          `json:"reasonCode,omitempty"`
	Count       *int            `json:"consecutiveFailures,omitempty"`
	Metrics     *health.Metrics `json:"metrics,omitempty"`
}

func newEvent(kind, severity, reason string) event {
	return event{Schema: 1, ID: store.NewID(), Type: kind, Occurred: time.Now().UnixMilli(), Severity: severity, Reason: reason}
}

// The caller locks notification_settings before reading target revisions. Writing
// the immutable event and its deliveries in that same transaction makes rollback safe.
func enqueue(ctx context.Context, tx *sql.Tx, e event, onlyTarget string) (string, error) {
	payload, err := json.Marshal(e)
	if err != nil {
		return "", err
	}
	var id string
	err = tx.QueryRowContext(ctx, `with targets as (
  select id,name,revision from notification_targets where enabled and
   (($1<>'' and id=$1) or ($1='' and events::jsonb ? $2 and (channel_ids::jsonb='[]'::jsonb or channel_ids::jsonb ? $3)))
 ), event as (
  insert into notification_events(event_id,event_type,payload,occurred_at,created_at)
  select $4,$2,$5,$6,$7 where exists(select from targets) returning event_id,event_type
 ), queued as (
  insert into notification_deliveries(id,event_id,target_id,target_name,target_revision,event_type,status,next_attempt_at,created_at,updated_at)
  select gen_random_uuid()::text,e.event_id,t.id,t.name,t.revision,e.event_type,'pending',$7,$7,$7 from event e cross join targets t
  returning id
 ) select coalesce(min(id),'') from queued`, onlyTarget, e.Type, e.ChannelID, e.ID, string(payload), e.Occurred, time.Now().UnixMilli()).Scan(&id)
	return id, err
}

// KeyChange records a key transition in the same transaction as the key update.
func KeyChange(ctx context.Context, tx *sql.Tx, keyID, previous, reason string) error {
	cfg, err := lockSettings(ctx, tx)
	if err != nil || !cfg.Enabled {
		return err
	}
	e := newEvent("key.disabled", "warning", "auto_temporary_disable")
	e.KeyID, e.Previous = keyID, previous
	var storedReason string
	err = tx.QueryRowContext(ctx, `select c.id,c.name,k.name,k.state,coalesce(k.auto_disable_reason,''),k.updated_at
 from channel_keys k join channels c on c.id=k.channel_id where k.id=$1`, keyID).Scan(&e.ChannelID, &e.ChannelName, &e.KeyName, &e.State, &storedReason, &e.Occurred)
	if err != nil || e.State == previous {
		return err
	}
	switch e.State {
	case "ACTIVE":
		e.Type, e.Severity, e.Reason = "key.recovered", "info", "probe_success"
		if reason == "manual" {
			e.Reason = "manual_recovery"
		} else if reason == "expired" {
			e.Reason = "expired"
		}
	case "MANUAL_DISABLED":
		e.Reason = "manual_disable"
	case "AUTO_PERMANENT":
		e.Reason = "auto_permanent_disable"
	case "AUTO_TEMPORARY":
		switch storedReason {
		case "daily_request_limit", "daily_token_limit", "daily_usd_limit":
			e.Reason = storedReason
		}
	}
	_, err = enqueue(ctx, tx, e, "")
	return err
}

type observation struct {
	event      event
	failed     bool
	generation uint64
}

type queue struct {
	mu           sync.Mutex
	enabled      bool
	updated      int64
	generation   uint64
	observations chan observation
}

func (q *queue) configure(cfg settings) {
	q.mu.Lock()
	defer q.mu.Unlock()
	if cfg.Updated < q.updated {
		return
	}
	if cfg.Updated != q.updated || cfg.Enabled != q.enabled {
		q.generation++
	}
	q.enabled, q.updated = cfg.Enabled, cfg.Updated
}

// Observe queues the outcome of one upstream attempt without blocking the request.
func (s *Service) Observe(a requestlog.Attempt) {
	outcome := a.Outcome()
	if a.ChannelID == "" || a.ChannelKeyID == "" || a.UpstreamModel == "" || outcome == "EXCLUDED" {
		return
	}
	q := &s.queue
	q.mu.Lock()
	defer q.mu.Unlock()
	if !q.enabled {
		return
	}
	// Only retain routing metadata. Upstream response text must never enter this queue.
	e := event{Occurred: time.Now().UnixMilli(), ChannelID: a.ChannelID, ChannelName: a.ChannelName, KeyID: a.ChannelKeyID, KeyName: a.ChannelKeyName, Model: a.UpstreamModel}
	select {
	case q.observations <- observation{e, outcome == "FAILURE", q.generation}:
	default:
		q.generation++
		if s.metrics != nil {
			s.metrics.NotificationDrops.Inc()
		}
	}
}

// Match the original JVM length-prefixed identity, including non-BMP model names.
func (e event) subject() string {
	identity := ""
	for _, v := range []string{e.ChannelID, e.KeyID, e.Model} {
		identity += fmt.Sprintf("%d:%s", len(utf16.Encode([]rune(v))), v)
	}
	return credential.Hash(identity)
}

type alert struct {
	active   bool
	state    string
	failures int
}

func loadAlert(ctx context.Context, tx *sql.Tx, subject, kind string) (alert, error) {
	var a alert
	err := tx.QueryRowContext(ctx, `select active,coalesce(state,''),consecutive_failures from notification_alert_states where subject=$1 and kind=$2`, subject, kind).Scan(&a.active, &a.state, &a.failures)
	if errors.Is(err, sql.ErrNoRows) {
		return alert{}, nil
	}
	return a, err
}

func (a alert) save(ctx context.Context, tx *sql.Tx, subject, kind string, before alert, e event) error {
	if e.Type != "" {
		e.Schema, e.ID, e.Previous, e.State = 1, store.NewID(), before.state, a.state
		id, err := enqueue(ctx, tx, e, "")
		if err != nil {
			return err
		}
		// A recovery can follow only an alert that actually had subscribers.
		if id == "" && a.active {
			a.active = before.active
			if before.active {
				a.state = before.state
			}
		}
	}
	_, err := tx.ExecContext(ctx, `insert into notification_alert_states(subject,kind,active,state,consecutive_failures,updated_at)
 values($1,$2,$3,$4,$5,$6) on conflict(subject,kind) do update set active=$3,state=$4,consecutive_failures=$5,updated_at=$6`,
		subject, kind, a.active, a.state, a.failures, e.Occurred)
	return err
}

func (s *Service) handleObservation(ctx context.Context, o observation, processed *uint64) error {
	q := &s.queue
	q.mu.Lock()
	valid := q.enabled && o.generation == q.generation
	updated := q.updated
	q.mu.Unlock()
	if !valid {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	cfg, err := lockSettings(ctx, tx)
	if err != nil || !cfg.Enabled || cfg.Updated != updated {
		return err
	}
	if *processed != o.generation {
		if _, err = tx.ExecContext(ctx, resetStreaks); err != nil {
			return err
		}
	}
	e := o.event
	subject := e.subject()
	before, err := loadAlert(ctx, tx, subject, "streak")
	if err != nil {
		return err
	}
	next := alert{state: "HEALTHY"}
	if o.failed {
		next.failures = min(before.failures+1, 1000000)
		next.state = "FAILING"
		next.active = before.active || next.failures >= cfg.Threshold
		if next.active && !before.active {
			e.Type, e.Severity, e.Reason = "attempt.consecutive_failures", "warning", "consecutive_failures"
		}
	} else if before.active {
		e.Type, e.Severity, e.Reason = "attempt.recovered", "info", "successful_attempt"
	}
	e.Count = &next.failures
	if err = next.save(ctx, tx, subject, "streak", before, e); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	*processed = o.generation
	return nil
}

var healthRank = map[string]int{"WARNING": 1, "CRITICAL": 2, "NO_CREDENTIALS": 3}

func (s *Service) updateHealthAlert(ctx context.Context, id string, h health.Snapshot, settingsUpdated int64) error {
	if h.State == "UNKNOWN" || h.State != "DISABLED" && h.State != "NO_CREDENTIALS" && h.Metrics.Attempts < health.SampleThreshold {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	cfg, err := lockSettings(ctx, tx)
	if err != nil || !cfg.Enabled || cfg.Updated != settingsUpdated {
		return err
	}
	before, err := loadAlert(ctx, tx, id, "health")
	if err != nil {
		return err
	}
	rank := healthRank[h.State]
	next := alert{active: rank > 0, state: h.State}
	e := event{Occurred: time.Now().UnixMilli(), ChannelID: id, Metrics: &h.Metrics}
	switch {
	case next.active && before.active && rank <= healthRank[before.state]:
		next.state = before.state
	case next.active:
		e.Type, e.Severity, e.Reason = "channel.unhealthy", "warning", "slow_first_token"
		if rank > 1 {
			e.Severity = "critical"
		}
		if h.State == "NO_CREDENTIALS" {
			e.Reason = "no_credentials"
		} else if float64(h.Metrics.Failures) >= float64(h.Metrics.Attempts)*health.WarningRate {
			e.Reason = "failure_rate"
		}
	case h.State == "HEALTHY" && before.active:
		e.Type, e.Severity, e.Reason = "channel.recovered", "info", "healthy"
	}
	if e.Type != "" {
		err = tx.QueryRowContext(ctx, "select name from channels where id=$1", id).Scan(&e.ChannelName)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
	}
	if err = next.save(ctx, tx, id, "health", before, e); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Service) refresh(ctx context.Context) error {
	var cfg settings
	err := s.db.QueryRowContext(ctx, readSettings).Scan(&cfg.Enabled, &cfg.Threshold, &cfg.Updated)
	if err != nil {
		return err
	}
	s.queue.configure(cfg)
	if cfg.Enabled {
		snapshots, err := s.recentHealth(ctx)
		if err != nil {
			return err
		}
		for id, h := range snapshots {
			if err = s.updateHealthAlert(ctx, id, h, cfg.Updated); err != nil {
				return err
			}
		}
	}
	cutoff := time.Now().Add(-30 * 24 * time.Hour).UnixMilli()
	for _, query := range []string{
		`delete from notification_deliveries where id in(select id from notification_deliveries where status in ('succeeded','failed','cancelled') and updated_at<$1 limit 1000)`,
		`delete from notification_events where event_id in(select e.event_id from notification_events e where created_at<$1 and not exists(select from notification_deliveries d where d.event_id=e.event_id) limit 1000)`,
		`delete from notification_alert_states where not active and updated_at<$1 and (subject,kind) in(select subject,kind from notification_alert_states where not active and updated_at<$1 limit 1000)`,
	} {
		if _, err = s.db.ExecContext(ctx, query, cutoff); err != nil {
			return err
		}
	}
	return nil
}

// Run processes observations and pending deliveries until ctx is cancelled.
func (s *Service) Run(ctx context.Context) {
	q := &s.queue
	var workers sync.WaitGroup
	defer workers.Wait()
	workers.Go(func() { s.runDeliveries(ctx) })
	workers.Go(func() {
		timer := time.NewTicker(time.Minute)
		defer timer.Stop()
		for ctx.Err() == nil {
			if err := s.refresh(ctx); err != nil && ctx.Err() == nil {
				if s.metrics != nil {
					s.metrics.NotificationFailed("health")
				}
				log.Printf("notification health: %T", err)
			}
			select {
			case <-ctx.Done():
				return
			case <-timer.C:
			}
		}
	})
	// The shutdown timer also bounds an observation already inside a transaction.
	work, cancel := context.WithCancel(context.WithoutCancel(ctx))
	defer cancel()
	stop := context.AfterFunc(ctx, func() { time.AfterFunc(2*time.Second, cancel) })
	defer stop()
	var processed uint64
	for {
		select {
		case <-ctx.Done():
			for work.Err() == nil {
				select {
				case o := <-q.observations:
					if err := s.handleObservation(work, o, &processed); err != nil {
						log.Printf("notification shutdown observation: %T", err)
						return
					}
				default:
					return
				}
			}
			return
		case o := <-q.observations:
			if err := s.handleObservation(work, o, &processed); err != nil && work.Err() == nil {
				q.mu.Lock()
				q.generation++
				q.mu.Unlock()
				if s.metrics != nil {
					s.metrics.NotificationFailed("observation")
				}
				log.Printf("notification observation: %T", err)
			}
		}
	}
}
