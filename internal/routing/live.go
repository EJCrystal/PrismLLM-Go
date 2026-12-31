package routing

import (
	"cmp"
	"encoding/json"
	"net/http"
	"slices"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

func (c Candidate) liveView(i int) fields {
	view := c.identity()
	view["score"] = c.breakdown
	view["position"] = c.rank
	view["order"] = i
	view["protocols"] = c.Protocols
	return view
}

func (rt *Router) liveRouting(w http.ResponseWriter, r *http.Request, routes map[string]*Route) {
	cooling, err := Cooldowns(r.Context(), rt.db)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	items := []fields{}
	now := time.Now().UnixMilli()
	for id, route := range routes {
		if !route.Mapped {
			continue
		}
		rt.Schedule(route.Pool, "", false, "", cooling, false)
		list := []fields{}
		active := 0
		var latest int64
		rt.mu.Lock()
		for i, c := range route.Pool {
			view := c.liveView(i)
			view["state"] = "idle"
			view["attempts"] = 0
			view["activeRequests"] = 0
			var last int64
			for _, stream := range []bool{false, true} {
				v := rt.samples[sampleKey(c.ID(), stream)]
				if v == nil {
					continue
				}
				view["attempts"] = view["attempts"].(int) + v.count
				if at := v.last["finishedAt"].(int64); at > last {
					last = at
					view["lastUsedAt"] = at
					view["state"] = v.last["state"]
					view["lastStatusCode"] = v.last["statusCode"]
					view["lastErrorCode"] = v.last["errorCode"]
					view["lastElapsedMs"] = v.last["elapsedMs"]
					view["lastFirstTokenMs"] = v.last["firstTokenMs"]
					view["tokensPerSecond"] = v.last["tokensPerSecond"]
				}
			}
			latest = max(latest, last)
			if reason := c.Selectable(); reason != "" || c.Policy.Disabled {
				if reason == "" {
					reason = "route_disabled"
				}
				view["state"] = "skipped"
				view["skipReason"] = reason
			}
			if c.Cooldown.Until > now {
				view["cooldownUntil"] = c.Cooldown.Until
				view["cooldownReason"] = c.Cooldown.Reason
				view["cooldownScope"] = c.scope
			}
			if st := rt.rates[c.Key.ID]; st != nil && st.models[c.Upstream] > 0 {
				view["state"] = "active"
				view["activeRequests"] = st.models[c.Upstream]
				active += st.models[c.Upstream]
			}
			list = append(list, view)
		}
		rt.mu.Unlock()
		items = append(items, fields{"modelId": id, "activeRequests": active, "lastUsedAt": store.Nullable(latest), "candidates": list})
	}
	slices.SortFunc(items, func(a, b fields) int { return cmp.Compare(a["modelId"].(string), b["modelId"].(string)) })
	rt.mu.Lock()
	traces := []fields{}
	for i := len(rt.traces) - 1; i >= 0; i-- {
		tr := rt.traces[i]
		if tr["finishedAt"] == nil || now-tr["updatedAt"].(int64) < 300000 {
			traces = append(traces, tr)
		}
	}
	snapshot, err := json.Marshal(fields{"instanceId": rt.instance, "sampledAt": now, "activityWindowMs": 300000, "routes": items, "traces": traces})
	rt.mu.Unlock()
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(snapshot)
}
