package gateway

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/metrics"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

type socketSession struct {
	id, keyID string
	opened    time.Time
	cancel    context.CancelFunc
	channel   *string
	active    bool
	turns     int64
}

type socketSessionView struct {
	ID          string  `json:"id"`
	ClientKeyID string  `json:"clientKeyId"`
	Channel     *string `json:"channel"`
	Active      bool    `json:"active"`
	Turns       int64   `json:"turns"`
	AgeMs       int64   `json:"ageMs"`
}

type socketSessionsView struct {
	Limit       int                 `json:"limit"`
	PerKeyLimit int                 `json:"perKeyLimit"`
	Sessions    []socketSessionView `json:"sessions"`
}

type socketSessions struct {
	mu          sync.Mutex
	limit       int
	perKeyLimit int
	byID        map[string]*socketSession
	byKey       map[string]int
	active      int
	drained     chan struct{}
}

func websocketConnectionLimit(name string, fallback int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(name))
	if raw == "" {
		return fallback, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil || v < 1 || v > 100000 {
		return 0, fmt.Errorf("%s requires an integer from 1 to 100000", name)
	}
	return v, nil
}

func newSocketSessions(m *metrics.Registry) (*socketSessions, error) {
	limit, err := websocketConnectionLimit("RESPONSES_WS_MAX_CONNECTIONS", 128)
	if err != nil {
		return nil, err
	}
	perKey, err := websocketConnectionLimit("RESPONSES_WS_MAX_CONNECTIONS_PER_KEY", 8)
	if err != nil {
		return nil, err
	}
	s := &socketSessions{limit: limit, perKeyLimit: perKey, byID: map[string]*socketSession{}, byKey: map[string]int{}}
	m.GaugeFunc("gateway_responses_ws_connections", "Responses WebSocket connections.", func() float64 {
		s.mu.Lock()
		defer s.mu.Unlock()
		return float64(len(s.byID))
	})
	m.GaugeFunc("gateway_responses_ws_active", "Responses WebSocket connections with a turn in progress.", func() float64 {
		s.mu.Lock()
		defer s.mu.Unlock()
		return float64(s.active)
	})
	m.GaugeFunc("gateway_responses_ws_limit", "Maximum Responses WebSocket connections.", func() float64 { return float64(s.limit) })
	return s, nil
}

func (s *socketSessions) full(keyID string, maxConcurrent *int) (instance, key bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byID) >= s.limit, s.keyFull(keyID, maxConcurrent)
}

// keyFull is called with mu held.
func (s *socketSessions) keyFull(keyID string, maxConcurrent *int) bool {
	limit := s.perKeyLimit
	if maxConcurrent != nil {
		limit = min(limit, *maxConcurrent)
	}
	return s.byKey[keyID] >= limit
}

func (s *socketSessions) acquire(gatewayContext context.Context, keyID string, maxConcurrent *int, cancel context.CancelFunc) (*socketSession, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if gatewayContext.Err() != nil {
		return nil, "shutdown"
	}
	if s.keyFull(keyID, maxConcurrent) {
		return nil, "key"
	}
	if len(s.byID) >= s.limit {
		return nil, "instance"
	}
	if len(s.byID) == 0 {
		s.drained = make(chan struct{})
	}
	slot := &socketSession{id: store.NewID(), keyID: keyID, opened: time.Now(), cancel: cancel}
	s.byID[slot.id] = slot
	s.byKey[keyID]++
	return slot, ""
}

func (s *socketSessions) release(slot *socketSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byID, slot.id)
	if slot.active {
		s.active--
	}
	s.byKey[slot.keyID]--
	if s.byKey[slot.keyID] == 0 {
		delete(s.byKey, slot.keyID)
	}
	if len(s.byID) == 0 {
		close(s.drained)
		s.drained = nil
	}
}

// wait is called after the gateway context has been cancelled.
func (s *socketSessions) wait(ctx context.Context) {
	s.mu.Lock()
	drained := s.drained
	s.mu.Unlock()
	if drained != nil {
		select {
		case <-ctx.Done():
		case <-drained:
		}
	}
}

func (s *socketSessions) setChannel(slot *socketSession, name string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	slot.channel = &name
}

func (s *socketSessions) startTurn(slot *socketSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	slot.active = true
	s.active++
}

func (s *socketSessions) endTurn(slot *socketSession, completed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if completed {
		slot.turns++
	}
	slot.active = false
	s.active--
}

func (s *socketSessions) snapshot() socketSessionsView {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	views := make([]socketSessionView, 0, len(s.byID))
	slots := make([]*socketSession, 0, len(s.byID))
	for _, slot := range s.byID {
		slots = append(slots, slot)
	}
	slices.SortFunc(slots, func(a, b *socketSession) int { return a.opened.Compare(b.opened) })
	for _, slot := range slots {
		views = append(views, socketSessionView{slot.id, slot.keyID, slot.channel, slot.active, slot.turns, now.Sub(slot.opened).Milliseconds()})
	}
	return socketSessionsView{s.limit, s.perKeyLimit, views}
}

func (s *socketSessions) disconnect(id string) bool {
	s.mu.Lock()
	slot := s.byID[id]
	s.mu.Unlock()
	if slot == nil {
		return false
	}
	slot.cancel()
	return true
}

func (s *Server) responseConnections(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, http.StatusOK, s.sockets.snapshot())
}

func (s *Server) disconnectResponse(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	admin.Audit(r, "websocket.disconnect", "connection", id, nil)
	if !s.sockets.disconnect(id) {
		httpapi.Fail(w, http.StatusNotFound, "connection_not_found", "连接已结束")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
