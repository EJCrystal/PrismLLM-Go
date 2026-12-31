// Package client manages caller keys and their model, route and IP access policies.
package client

import (
	"database/sql"
	"net/http"
	"time"
)

// Activity provides current caller key usage from one minute window.
type Activity interface {
	ClientActivity(ids []string) (time.Time, map[string]KeyActivity)
}

// KeyActivity contains the in-memory usage counters of a caller key.
type KeyActivity struct {
	ConcurrentRequests    int
	CurrentMinuteRequests int
}

type Service struct {
	db       *sql.DB
	activity Activity
}

func New(db *sql.DB, activity Activity) *Service {
	return &Service{db: db, activity: activity}
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/api/client-keys", s.list)
	mux.HandleFunc("POST /admin/api/client-keys", s.save)
	mux.HandleFunc("PUT /admin/api/client-keys/{id}", s.save)
	mux.HandleFunc("POST /admin/api/client-keys/{id}/rotate", s.save)
	mux.HandleFunc("POST /admin/api/client-keys/{id}/revoke", s.save)
	mux.HandleFunc("DELETE /admin/api/client-keys/{id}", s.save)
}
