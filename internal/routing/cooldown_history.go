package routing

import (
	"strings"
	"sync"
)

const (
	cooldownHistoryCapacity = 2048
	cooldownReportLimit     = 50
)

// CooldownEvent records an instance-local change to a cooldown.
type CooldownEvent struct {
	At      int64
	Scope   string
	KeyID   string
	Model   string
	Reason  string
	Cleared bool
}

type cooldownChange struct {
	at       int64
	stateKey string
	reason   string
	cleared  bool
}

type cooldownHistory struct {
	mu      sync.Mutex
	changes []cooldownChange
	next    int
}

func (h *cooldownHistory) record(change cooldownChange) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.changes) < cooldownHistoryCapacity {
		h.changes = append(h.changes, change)
		return
	}
	h.changes[h.next] = change
	h.next = (h.next + 1) % cooldownHistoryCapacity
}

// CooldownEvents returns up to 50 recent changes for a channel in [from, to), newest first.
func (rt *Router) CooldownEvents(channelID string, from, to int64) []CooldownEvent {
	h := &rt.cooldownHistory
	h.mu.Lock()
	defer h.mu.Unlock()
	events := make([]CooldownEvent, 0)
	for i := len(h.changes) - 1; i >= 0 && len(events) < cooldownReportLimit; i-- {
		change := h.changes[(h.next+i)%len(h.changes)]
		if change.at < from || change.at >= to {
			continue
		}
		parts := strings.SplitN(change.stateKey, ":", 4)
		if len(parts) < 2 || parts[1] != channelID {
			continue
		}
		event := CooldownEvent{At: change.at, Reason: change.reason, Cleared: change.cleared}
		switch {
		case parts[0] == "ch" && len(parts) == 2:
			event.Scope = "channel"
		case parts[0] == "key" && len(parts) == 3:
			event.Scope, event.KeyID = "key", parts[2]
		case parts[0] == "kc" && len(parts) == 4:
			event.Scope, event.KeyID, event.Model = "candidate", parts[2], parts[3]
		default:
			continue
		}
		events = append(events, event)
	}
	return events
}
