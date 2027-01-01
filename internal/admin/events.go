package admin

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

// Activity supplies routing occupancy and its change counter for admin subscribers.
type Activity interface {
	Changes() uint64
	TraceChanges() uint64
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

// providerVersion distinguishes identical revision numbers across gateway restarts.
func (s *Service) providerVersion(revision uint64) string {
	return s.instance + ":" + strconv.FormatUint(revision, 10)
}

func (s *Service) events(w http.ResponseWriter, r *http.Request) {
	select {
	case s.streams <- struct{}{}:
		defer func() { <-s.streams }()
	default:
		httpapi.Fail(w, http.StatusTooManyRequests, "admin_event_limit", "实时连接过多，请稍后重试")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	controller := http.NewResponseController(w)
	emit := func(event string, data any) bool {
		raw, err := json.Marshal(data)
		if err != nil {
			return false
		}
		_, err = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, raw)
		return err == nil && controller.Flush() == nil
	}
	providers, logs := s.providers.Load(), s.logs.Load()
	traces, occupancy := s.activity.TraceChanges(), s.activity.Changes()
	if _, err := fmt.Fprint(w, "retry: 3000\n"); err != nil {
		return
	}
	if !emit("ready", map[string]string{"providerVersion": s.providerVersion(providers)}) || !emit("occupancy", s.activity.Occupancy()) {
		return
	}
	empty := struct{}{}
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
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
			if !emit("providers", empty) {
				return
			}
			providers = v
		}
		if v := s.logs.Load(); v != logs {
			if !emit("request-logs", empty) {
				return
			}
			logs = v
		}
		if v := s.activity.TraceChanges(); v != traces {
			if !emit("routing", empty) {
				return
			}
			traces = v
		}
		if v := s.activity.Changes(); v != occupancy {
			if !emit("occupancy", s.activity.Occupancy()) {
				return
			}
			occupancy = v
		}
		if i%10 == 9 && !emit("heartbeat", empty) {
			return
		}
	}
}
