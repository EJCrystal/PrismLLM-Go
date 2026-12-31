// Package requestlog prices requests, stores their usage and serves the admin reports.
package requestlog

import (
	"context"
	"database/sql"
	"net/http"
	"sync"
)

const dayMillis int64 = 86_400_000

// Service manages request logs and coordinates cleanup and compression jobs.
type Service struct {
	db                *sql.DB
	lifetime          context.Context
	settingsMu        sync.Mutex
	reschedule        chan struct{}
	cleanupMu         sync.Mutex
	compressionMu     sync.Mutex
	compressionCancel context.CancelFunc
}

// New uses the server lifetime for compression jobs that outlive the HTTP request.
func New(ctx context.Context, db *sql.DB) *Service {
	return &Service{db: db, lifetime: ctx}
}

// Register adds the log, pricing and usage endpoints to the admin mux.
func (s *Service) Register(mux *http.ServeMux, hasComparison func(int64) bool) {
	for _, path := range []string{"/admin/api/model-prices", "/admin/api/model-default-prices"} {
		mux.HandleFunc("GET "+path, s.prices)
		mux.HandleFunc("POST "+path, s.prices)
		mux.HandleFunc("PUT "+path+"/{id}", s.prices)
		mux.HandleFunc("DELETE "+path+"/{id}", s.prices)
	}
	mux.HandleFunc("POST /admin/api/model-prices/batch", s.prices)
	mux.HandleFunc("GET /admin/api/request-logs", func(w http.ResponseWriter, r *http.Request) {
		s.listLogs(w, r, hasComparison)
	})
	mux.HandleFunc("GET /admin/api/request-logs/{id}/body", s.logBody)
	mux.HandleFunc("GET /admin/api/request-logs/filter-options", s.logFilters)
	mux.HandleFunc("GET /admin/api/usage-report", s.usageReport)
	mux.HandleFunc("GET /admin/api/request-log-retention", s.retentionAPI)
	mux.HandleFunc("PUT /admin/api/request-log-retention", s.retentionAPI)
	mux.HandleFunc("POST /admin/api/request-log-retention/cleanup", s.retentionAPI)
	mux.HandleFunc("GET /admin/api/request-log-bodies/compression", s.compressionAPI)
	mux.HandleFunc("POST /admin/api/request-log-bodies/compression/{action}", s.compressionAPI)
}
