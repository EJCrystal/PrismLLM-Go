package routing

import (
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/client"
)

// ClientActivity samples the requested caller counters and their minute under one lock.
func (rt *Router) ClientActivity(ids []string) (time.Time, map[string]client.KeyActivity) {
	rt.mu.Lock()
	defer rt.mu.Unlock()

	now := time.Now()
	minute := now.Unix() / 60
	activity := make(map[string]client.KeyActivity, len(ids))
	for _, id := range ids {
		if state := rt.rates[id]; state != nil && state.channel == "" {
			usage := client.KeyActivity{ConcurrentRequests: state.active}
			if state.minute == minute {
				usage.CurrentMinuteRequests = state.requests
			}
			activity[id] = usage
		}
	}
	return now, activity
}
