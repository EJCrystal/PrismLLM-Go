// Package admin handles administrator accounts, sessions, auditing and live updates.
package admin

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/metrics"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

// Service owns the session lock and event counters for one gateway instance.
type Service struct {
	db         *sql.DB
	metrics    *metrics.Registry
	audits     *auditJournal
	sourceIP   func(*http.Request) string
	activity   Activity
	done       <-chan struct{}
	sessionsMu sync.Mutex
	instance   string
	streams    chan struct{}
	providers  atomic.Uint64
	logs       atomic.Uint64
}

// New ties the lifetime of admin event streams to ctx.
func New(ctx context.Context, db *sql.DB, sourceIP func(*http.Request) string, activity Activity) *Service {
	return &Service{
		db: db, sourceIP: sourceIP, activity: activity, done: ctx.Done(),
		instance: store.NewID(), streams: make(chan struct{}, 32),
	}
}

func (s *Service) SetMetrics(m *metrics.Registry) { s.metrics = m }

// Bootstrap creates the configured administrator on the first startup.
func (s *Service) Bootstrap(ctx context.Context) error {
	var exists bool
	if err := s.db.QueryRowContext(ctx, "select exists(select 1 from admin_users)").Scan(&exists); err != nil || exists {
		return err
	}
	password := config.String("ADMIN_PASSWORD", "")
	if strings.TrimSpace(password) == "" {
		return errors.New("set ADMIN_PASSWORD before first startup")
	}
	_, err := s.db.ExecContext(ctx, "insert into admin_users(id,username,password_hash,created_at) values($1,$2,$3,$4) on conflict(username) do nothing", store.NewID(), config.String("ADMIN_USERNAME", "admin"), passwordHash(password), time.Now().UnixMilli())
	return err
}

// Register installs the account, audit and event endpoints on the admin mux.
func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /admin/api/login", s.login)
	mux.HandleFunc("POST /admin/api/logout", s.logout)
	mux.HandleFunc("GET /admin/api/me", s.profile)
	mux.HandleFunc("PUT /admin/api/account/avatar", s.profile)
	mux.HandleFunc("PUT /admin/api/account/password", s.changePassword)
	mux.HandleFunc("GET /admin/api/audit-logs", s.auditLogs)
	mux.HandleFunc("GET /admin/api/events", s.events)
}
