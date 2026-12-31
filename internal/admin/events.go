package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// Activity supplies routing occupancy and its change counter for admin subscribers.
type Activity interface {
	Changes() uint64
	Occupancy() map[string]any
}

// ProvidersChanged signals that the console should refresh provider information.
func (s *Service) ProvidersChanged() {
	s.providers.Add(1)
}

// LogsChanged signals that new request logs are available.
func (s *Service) LogsChanged() {
	s.logs.Add(1)
}

func (s *Service) events(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	emit := func(event string, data any) {
		raw, _ := json.Marshal(data)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, raw)
		http.NewResponseController(w).Flush()
	}
	empty := struct{}{}
	emit("ready", empty)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	providers, logs := s.providers.Load(), s.logs.Load()
	var occupancy uint64
	for i := 0; ; i++ {
		select {
		case <-r.Context().Done():
			return
		case <-s.done:
			return
		case <-ticker.C:
		}
		var valid bool
		err := s.db.QueryRowContext(r.Context(), "select exists(select 1 from admin_sessions where token_hash=$1 and expires_at>$2)", stateFrom(r).token, time.Now().UnixMilli()).Scan(&valid)
		if err != nil || !valid {
			emit("session-expired", empty)
			return
		}
		if v := s.providers.Load(); v != providers {
			emit("providers", empty)
			providers = v
		}
		if v := s.logs.Load(); v != logs {
			emit("request-logs", empty)
			logs = v
		}
		if v := s.activity.Changes(); i == 0 || v != occupancy {
			emit("occupancy", s.activity.Occupancy())
			occupancy = v
		}
		if i%10 == 9 {
			emit("heartbeat", empty)
		}
	}
}
