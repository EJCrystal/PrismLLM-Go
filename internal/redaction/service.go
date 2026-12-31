// Package redaction masks sensitive request data and restores placeholders in upstream responses.
package redaction

import (
	"context"
	"database/sql"
	"encoding/json"
	"slices"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
)

type fields = map[string]any

// Service loads the current policy and manages a bounded in-memory comparison cache.
type Service struct {
	db          *sql.DB
	masterKey   []byte
	logs        *requestlog.Service
	comparisons comparisonStore
}

// New uses the gateway master key to generate stable placeholders across requests.
func New(db *sql.DB, key []byte, logs *requestlog.Service) *Service {
	return &Service{db: db, masterKey: slices.Clone(key), logs: logs}
}

// Redact applies the current policy and reuses bindings only for the same client,
// conversation and settings revision. A blocked request has no upstream body.
func (s *Service) Redact(ctx context.Context, body []byte, clientID, session string) (*Session, error) {
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return &Session{Body: body}, nil
	}
	d := s.newSession(cfg)
	d.Body = body
	d.bindings = s.comparisons.bindings(clientID, session, cfg.Updated)
	obj, err := httpapi.DecodeObject(body)
	if err != nil {
		return nil, err
	}
	masked := d.walk(obj, walkPath{}, false)
	if d.Masked {
		d.original = body
		d.Body, err = json.Marshal(masked)
		if err != nil {
			return nil, err
		}
		if !d.Blocked {
			s.comparisons.remember(clientID, session, d)
		}
	}
	if d.Blocked {
		d.Body = nil
	}
	return d, nil
}
