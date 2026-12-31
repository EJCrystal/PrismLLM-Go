// Package notification manages alert subscriptions and ordered delivery to webhooks and Feishu.
package notification

import (
	"context"
	"database/sql"

	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/health"
)

type fields = map[string]any

// Service owns the delivery queue and tracks changes in channel health.
type Service struct {
	db           *sql.DB
	vault        *credential.Vault
	recentHealth func(context.Context) (map[string]health.Snapshot, error)
	queue        queue
}

func New(db *sql.DB, vault *credential.Vault, recentHealth func(context.Context) (map[string]health.Snapshot, error)) *Service {
	return &Service{
		db:           db,
		vault:        vault,
		recentHealth: recentHealth,
		queue:        queue{observations: make(chan observation, 1024)},
	}
}
