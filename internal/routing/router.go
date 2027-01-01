// Package routing builds model routes, schedules upstream credentials and tracks live traffic.
package routing

import (
	"database/sql"
	"sync"
	"sync/atomic"

	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

type fields = map[string]any

// Router holds the gateway instance's admission counters, scheduling data and live traces.
type Router struct {
	db               *sql.DB
	instance         string
	changes          atomic.Uint64
	traceChanges     atomic.Uint64
	cooldownHistory  cooldownHistory
	cooldownMu       sync.Mutex
	cooldowns        map[string]cooldownState
	cooldownInFlight map[string]chan struct{}
	cooldownPending  map[string]cooldownWrite
	cooldownSignal   chan struct{}

	mu             sync.Mutex
	rates          map[string]*rateState
	samples        map[string]*sample
	history        map[string]qualitySample
	bindings       map[string]affinityBinding
	bindingVersion uint64
	traces         []fields
	seq            uint64
}

func New(db *sql.DB) *Router {
	return &Router{
		db:               db,
		cooldowns:        make(map[string]cooldownState),
		cooldownPending:  make(map[string]cooldownWrite),
		cooldownInFlight: make(map[string]chan struct{}),
		cooldownSignal:   make(chan struct{}, 1),
		instance:         store.NewID(),
		rates:            make(map[string]*rateState),
		samples:          make(map[string]*sample),
		bindings:         make(map[string]affinityBinding),
	}
}

// Changes reports occupancy changes since the last admission or release.
func (rt *Router) Changes() uint64 { return rt.changes.Load() }

// TraceChanges tracks live routing updates independently of occupancy changes.
func (rt *Router) TraceChanges() uint64 { return rt.traceChanges.Load() }
