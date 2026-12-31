// Package health reports channel availability and performance from request attempts.
package health

import (
	"context"
	"database/sql"
	"net/http"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
)

// Service reads activity and maintains the attempt index for older request logs.
type Service struct {
	db   *sql.DB
	logs *requestlog.Service
}

func New(db *sql.DB, logs *requestlog.Service) *Service {
	return &Service{db: db, logs: logs}
}

// Register adds the channel overview and detail endpoints to the admin mux.
func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/api/channel-health", s.handleReport)
	mux.HandleFunc("GET /admin/api/channels/{id}/health", s.handleReport)
}

// Recent returns the last hour's health for each channel in a single read snapshot.
func (s *Service) Recent(ctx context.Context) (map[string]Snapshot, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := time.Now().UnixMilli()
	p := window{from: now - hourMillis, to: now, tx: tx}
	channels, err := p.channels(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := p.pending(ctx)
	if err != nil {
		return nil, err
	}
	return p.recent(ctx, channels, pending, currentThresholds())
}

func (s *Service) handleReport(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	query := r.URL.Query()
	windowName := query.Get("window")
	if !query.Has("window") {
		windowName = "24h"
	}
	days := map[string]int64{"24h": 1, "7d": 7, "15d": 15, "30d": 30}[windowName]
	if days == 0 {
		httpapi.Fail(w, 400, "invalid_health_window", "时间范围仅支持 24h、7d、15d、30d")
		return
	}
	ctx := r.Context()
	retention, err := s.logs.RetentionPolicy(ctx)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	cooldowns, err := routing.Cooldowns(ctx, s.db)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer tx.Rollback()
	now := time.Now().UnixMilli()
	p := window{from: now - days*dayMillis, to: now, channel: r.PathValue("id"), tx: tx}
	result, err := p.report(ctx, windowName, retention.Days, cooldowns)
	if httpapi.ChannelReadError(w, err) {
		return
	}
	httpapi.JSON(w, 200, result)
}
