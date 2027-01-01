// Package usage reserves daily quotas and durably settles completed requests.
package usage

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"sync/atomic"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/metrics"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

// Service settles quota charges and request logs with independent durable receipts.
type Service struct {
	db      *sql.DB
	vault   *credential.Vault
	logs    *requestlog.Service
	onLog   func()
	dropped atomic.Uint64
	journal journalState
	metrics *metrics.Registry
}

// New calls onLog once for each newly committed request log, including replays.
func New(db *sql.DB, vault *credential.Vault, logs *requestlog.Service, onLog func()) *Service {
	return &Service{db: db, vault: vault, logs: logs, onLog: onLog}
}

func (s *Service) SetMetrics(m *metrics.Registry) { s.metrics = m }

// Dropped counts request logs that could be neither journaled nor inserted.
func (s *Service) Dropped() uint64 {
	return s.dropped.Load()
}

// Run retries pending local writes on startup and periodically until shutdown.
func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	s.journal.init.Do(s.refreshStorage)
	for ctx.Err() == nil {
		s.retryUnpersisted(ctx)
		if err := s.replayPending(ctx); err != nil && ctx.Err() == nil {
			log.Printf("usage replay pending: %T", err)
		}
		s.refreshStorage()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Finish records the request and charges its leases even if the caller has disconnected.
func (s *Service) Finish(ctx context.Context, l requestlog.Entry, client Lease, upstream []Charge) (int64, error) {
	// Reports use completion time. Quota charges retain their admission windows.
	l.CreatedAt = time.Now().UnixMilli()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	s.logs.Prepare(ctx, &l)
	event := usageEvent{ID: store.NewID(), Log: l, Client: client, Charges: upstream}
	journalErr := s.journalEvent(event)
	if journalErr != nil {
		log.Printf("usage journal unavailable, writing directly: %v", journalErr)
	}
	id, quotaErr, logErr := s.persist(ctx, event)
	if journalErr != nil && (quotaErr != nil || logErr != nil) {
		s.journal.remember(event, logErr != nil, &s.dropped)
	}
	if s.metrics != nil {
		if quotaErr != nil {
			s.metrics.SettlementFailed("quota")
		}
		if logErr != nil {
			s.metrics.LogWriteFailures.Inc()
			s.metrics.SettlementFailed("request_log")
		}
	}
	return id, errors.Join(quotaErr, logErr)
}
