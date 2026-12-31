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
}

// New calls onLog once for each newly committed request log, including replays.
func New(db *sql.DB, vault *credential.Vault, logs *requestlog.Service, onLog func()) *Service {
	return &Service{db: db, vault: vault, logs: logs, onLog: onLog}
}

// Dropped counts request logs that could be neither journaled nor inserted.
func (s *Service) Dropped() uint64 {
	return s.dropped.Load()
}

// Run retries pending local writes on startup and periodically until shutdown.
func (s *Service) Run(ctx context.Context) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := s.replayPending(ctx, ""); err != nil && ctx.Err() == nil {
			log.Printf("usage replay pending: %T", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// Finish records the request and charges its leases even if the caller has disconnected.
func (s *Service) Finish(ctx context.Context, l requestlog.Entry, client, upstream Lease) (int64, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	s.logs.Prepare(ctx, &l)
	event := usageEvent{ID: store.NewID(), Log: l, Client: client, Upstream: upstream}
	journalErr := s.writeEvent(event)
	if journalErr != nil {
		log.Printf("usage journal unavailable, writing directly: %v", journalErr)
	}
	id, quotaErr, logErr := s.persist(ctx, event)
	if logErr != nil && journalErr != nil {
		s.dropped.Add(1)
	}
	return id, errors.Join(quotaErr, logErr)
}

// SettleRound charges one search call to its upstream lease. The combined request
// is logged and charged to the client by Finish.
func (s *Service) SettleRound(ctx context.Context, round requestlog.Entry, upstream Lease) error {
	event := usageEvent{ID: store.NewID(), Log: round, Upstream: upstream, QuotaOnly: true}
	if err := s.writeEvent(event); err != nil {
		log.Printf("search quota journal unavailable: %v", err)
	}
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err, _ := s.persist(finish, event)
	return err
}
