// Package detection runs model connectivity checks, IQ benchmarks and fingerprint jobs.
package detection

import (
	"context"
	"database/sql"
	"net/http"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/extension"
)

type fields = map[string]any

// Service tracks detection jobs for one gateway instance.
type Service struct {
	db          *sql.DB
	ctx         context.Context
	startedAt   int64
	checkModel  func(context.Context, Probe) Result
	judgeClient *http.Client
	judges      extension.Registry
}

// New binds asynchronous jobs to the server lifetime. The external judge uses a
// separate direct client and only receives the generated document.
func New(ctx context.Context, db *sql.DB, checkModel func(context.Context, Probe) Result, judgeClient *http.Client) *Service {
	return &Service{
		db: db, ctx: ctx, startedAt: time.Now().UnixMilli(), checkModel: checkModel, judgeClient: judgeClient,
		judges: extension.Load(config.String("IQ_JUDGE_PLUGIN_DIR", "plugins/iq-judges"), "local", "manxue"),
	}
}
