// Package health reports channel availability and performance from request attempts.
package health

import (
	"context"
	"database/sql"
	"net/http"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
)

// Service reads activity and maintains the attempt index for older request logs.
type Service struct {
	db              *sql.DB
	logs            *requestlog.Service
	routing         *routing.Router
	admissionBlocks func(context.Context, map[string]channel.Limits, time.Time) (map[string]string, error)
}

type reportRange struct {
	duration int64
	bucket   int64
}

var reportRanges = map[string]reportRange{
	"15m": {15 * minuteMillis, minuteMillis},
	"1h":  {hourMillis, 5 * minuteMillis},
	"6h":  {6 * hourMillis, 15 * minuteMillis},
	"24h": {dayMillis, hourMillis},
	"7d":  {7 * dayMillis, 6 * hourMillis},
	"15d": {15 * dayMillis, dayMillis},
	"30d": {30 * dayMillis, dayMillis},
}

func New(db *sql.DB, logs *requestlog.Service) *Service {
	return &Service{db: db, logs: logs}
}

// SetRouting connects cooldown state and history before serving requests.
func (s *Service) SetRouting(router *routing.Router) {
	s.routing = router
}

// SetAdmissionBlocks connects the live, read-only upstream admission preview.
func (s *Service) SetAdmissionBlocks(check func(context.Context, map[string]channel.Limits, time.Time) (map[string]string, error)) {
	s.admissionBlocks = check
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
	channels, err := healthChannels(ctx, tx, "", now)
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
	rangeSpec, ok := reportRanges[windowName]
	if !ok {
		httpapi.Fail(w, 400, "invalid_health_window", "时间范围仅支持 15m、1h、6h、24h、7d、15d、30d")
		return
	}
	ctx := r.Context()
	retention, err := s.logs.RetentionPolicy(ctx)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	now := time.Now()
	channelID := r.PathValue("id")
	var channels []channelInfo
	var blocks map[string]string
	if channelID != "" {
		channels, err = healthChannels(ctx, s.db, channelID, now.UnixMilli())
		if err == nil && len(channels) == 0 {
			err = sql.ErrNoRows
		}
		if httpapi.ChannelReadError(w, err) {
			return
		}
		// Check admission before taking a report transaction, so it can query
		// the ledger without needing a second pooled connection.
		if s.admissionBlocks != nil {
			targets := make(map[string]channel.Limits, len(channels[0].keys))
			for _, key := range channels[0].keys {
				key.RateLimit.ResetRevision = key.QuotaRevision
				targets[key.ID] = key.RateLimit
			}
			blocks, err = s.admissionBlocks(ctx, targets, now)
			if httpapi.ChannelReadError(w, err) {
				return
			}
		}
	}
	var cooldowns map[string]routing.Cooldown
	var history func(string, int64, int64) []routing.CooldownEvent
	if s.routing != nil {
		cooldowns, history = s.routing.Cooldowns(), s.routing.CooldownEvents
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer tx.Rollback()
	if channelID == "" {
		channels, err = healthChannels(ctx, tx, "", now.UnixMilli())
		if httpapi.ChannelReadError(w, err) {
			return
		}
	}
	p := window{from: now.UnixMilli() - rangeSpec.duration, to: now.UnixMilli(), channel: channelID, tx: tx, cooldownHistory: history}
	result, err := p.report(ctx, windowName, retention.Days, channels, cooldowns, blocks)
	if httpapi.ChannelReadError(w, err) {
		return
	}
	httpapi.JSON(w, 200, result)
}
