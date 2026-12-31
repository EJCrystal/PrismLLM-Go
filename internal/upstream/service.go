// Package upstream applies system prompts, header profiles and per-channel request overrides.
package upstream

import (
	"database/sql"
	"net/http"
	"sync/atomic"
)

type fields = map[string]any

type Service struct {
	db            *sql.DB
	transport     *http.Transport
	headerRefresh atomic.Bool
}

func New(db *sql.DB, transport *http.Transport) *Service {
	return &Service{db: db, transport: transport}
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/api/system-prompt-settings", s.promptSettings)
	mux.HandleFunc("PUT /admin/api/system-prompt-settings", s.promptSettings)
	mux.HandleFunc("GET /admin/api/upstream-request-settings", s.requestSettings)
	mux.HandleFunc("PUT /admin/api/upstream-request-settings", s.requestSettings)
	mux.HandleFunc("POST /admin/api/upstream-request-settings/header-catalog/refresh", s.requestSettings)
	mux.HandleFunc("PUT /admin/api/upstream-request-settings/header-profiles/{profileId}/pin", s.requestSettings)
	mux.HandleFunc("DELETE /admin/api/upstream-request-settings/header-profiles/{profileId}/pin", s.requestSettings)
}
