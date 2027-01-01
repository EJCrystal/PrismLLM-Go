package routing

import (
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
)

type rateState struct {
	active, requests int
	minute           int64
	last             time.Time
	tokens           float64
	channel          string
	models           map[string]int
}

func (rt *Router) InFlight(id string) int {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if state := rt.rates[id]; state != nil {
		return state.active
	}
	return 0
}

func (rt *Router) MinuteRequests(id string) int {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	if state := rt.rates[id]; state != nil && state.minute == time.Now().Unix()/60 {
		return state.requests
	}
	return 0
}

// Admit reserves one in-flight request and returns a release function on success.
// Caller RPM resets at UTC minute boundaries. Each upstream has a continuously refilled bucket.
func (rt *Router) Admit(id, channelID, model string, limit channel.Limits) (func(), string, int) {
	release, reason, after := rt.admit(id, channelID, model, limit)
	if release == nil {
		return nil, reason, after
	}
	return func() { release(false) }, "", 0
}

// AdmitClient reserves concurrency and RPM before the request body is read.
// Release with refund=true only when daily admission fails in the same minute.
func (rt *Router) AdmitClient(id string, limit channel.Limits) (release func(refund bool), reason string, after int) {
	return rt.admit(id, "", "", limit)
}

func (rt *Router) admit(id, channelID, model string, limit channel.Limits) (func(bool), string, int) {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	now := time.Now()

	st := rt.rates[id]
	if st == nil {
		st = &rateState{models: map[string]int{}, channel: channelID}
		rt.rates[id] = st
	}
	if st.minute != now.Unix()/60 {
		st.minute = now.Unix() / 60
		st.requests = 0
	}
	if channelID == "" || limit.Active {
		if n := limit.MaxConcurrentRequests; n != nil && st.active >= *n {
			return nil, "concurrency_limit_exceeded", 1
		}
		if n := limit.RequestsPerMinute; n != nil && (channelID == "" || *n > 0) {
			if channelID == "" {
				if st.requests >= *n {
					return nil, "rate_limit_exceeded", 60 - now.Second()
				}
			} else {
				rpm := float64(*n)
				st.tokens = st.refilledTokens(*n, now)
				st.last = now
				if st.tokens < 1 {
					return nil, "rate_limit_exceeded", int((1-st.tokens)*60/rpm) + 1
				}
				st.tokens--
			}
		}
	}
	st.active++
	st.requests++
	st.models[model]++
	rt.changes.Add(1)
	minute := st.minute
	return func(refund bool) {
		rt.mu.Lock()
		defer rt.mu.Unlock()
		if refund && st.minute == minute {
			st.requests--
		}
		st.active--
		st.models[model]--
		if st.models[model] == 0 {
			delete(st.models, model)
		}
		rt.changes.Add(1)
	}, "", 0
}

func (rt *Router) Occupancy() fields {
	rt.mu.Lock()
	defer rt.mu.Unlock()
	clients, channels := []fields{}, []fields{}
	grouped := map[string]fields{}
	for id, state := range rt.rates {
		if state.active == 0 {
			continue
		}
		if state.channel == "" {
			clients = append(clients, fields{"clientKeyId": id, "concurrentRequests": state.active})
			continue
		}
		ch := grouped[state.channel]
		if ch == nil {
			ch = fields{"channelId": state.channel, "concurrentRequests": 0, "keys": []fields{}}
			grouped[state.channel] = ch
			channels = append(channels, ch)
		}
		models := []fields{}
		for name, n := range state.models {
			models = append(models, fields{"upstreamModel": name, "concurrentRequests": n})
		}
		ch["keys"] = append(ch["keys"].([]fields), fields{"keyId": id, "concurrentRequests": state.active, "models": models})
		ch["concurrentRequests"] = ch["concurrentRequests"].(int) + state.active
	}
	return fields{"sampledAt": time.Now().UnixMilli(), "channels": channels, "clientKeys": clients}
}

// UpstreamAdmissionPreview reads the active count and the refilled token balance
// without consuming a token or changing the minute counters.
func (rt *Router) UpstreamAdmissionPreview(id string, limit channel.Limits, now time.Time) string {
	if !limit.Active {
		return ""
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	state := rt.rates[id]
	if state == nil {
		return ""
	}
	if n := limit.MaxConcurrentRequests; n != nil && state.active >= *n {
		return "并发已满"
	}
	if n := limit.RequestsPerMinute; n != nil && *n > 0 && state.refilledTokens(*n, now) < 1 {
		return "每分钟请求数已满"
	}
	return ""
}

func (st *rateState) refilledTokens(rpm int, now time.Time) float64 {
	rate := float64(rpm)
	return min(rate, st.tokens+max(0, now.Sub(st.last).Minutes())*rate)
}
