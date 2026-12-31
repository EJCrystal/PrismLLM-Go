package routing

import (
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

func (route *Route) view(detail, options bool) fields {
	var pin any
	preferred := preferredChannelIDs(route.preferred)
	if len(preferred) > 0 {
		pin = preferred[0]
	}
	view := fields{"modelId": route.model, "revision": route.revision, "pinnedChannelId": pin,
		"preferredChannelIds": preferred, "preferredTargets": route.preferred}
	entries := []fields{}
	seen := map[string]fields{}
	available := 0
	for _, c := range route.Pool {
		row := seen[c.KeyRef()]
		if row == nil {
			reason := c.Selectable()
			row = fields{"channelId": c.Channel.ID, "credentialId": c.Key.ID, "credentialType": "static", "selectable": reason == ""}
			if reason != "" {
				row["reason"] = reason
			}
			if detail {
				row["channelName"] = c.Channel.Name
				row["credentialName"] = c.Key.Name
				row["credentialState"] = c.Key.State
				row["routeWeight"] = c.Policy.Weight
				row["routeDisabled"] = c.Policy.Disabled
				row["upstreamModels"] = []string{}
				row["protocols"] = []string{}
			}
			entries = append(entries, row)
			seen[c.KeyRef()] = row
		}
		if c.Selectable() == "" {
			row["selectable"] = true
			delete(row, "reason")
		}
		if detail {
			row["upstreamModels"] = append(row["upstreamModels"].([]string), c.Upstream)
			for _, p := range c.Protocols {
				if !slices.Contains(row["protocols"].([]string), p) {
					row["protocols"] = append(row["protocols"].([]string), p)
				}
			}
		}
	}
	for _, row := range entries {
		if row["selectable"].(bool) {
			available++
		}
	}
	switch {
	case detail:
		view["availableCredentials"] = entries
		view["effectiveRevision"] = route.effectiveRevision()
		view["preferredChannels"] = route.preferredChannels(preferred)
	case options:
		view["entries"] = entries
	default:
		view["availableCount"] = available
		view["totalCount"] = len(entries)
	}
	return view
}

// Register installs the route policy, occupancy and live traffic endpoints.
func (rt *Router) Register(m *http.ServeMux) {
	m.HandleFunc("GET /admin/api/occupancy", func(w http.ResponseWriter, r *http.Request) {
		httpapi.JSON(w, 200, rt.Occupancy())
	})
	for _, p := range []string{"/model-routes", "/model-routes/options", "/model-routes/detail", "/routing/live"} {
		m.HandleFunc("GET /admin/api"+p, rt.routes)
	}
	m.HandleFunc("PUT /admin/api/model-routes", rt.editRoute)
	m.HandleFunc("PUT /admin/api/model-routes/credential-policy", rt.editRoute)
}

func (rt *Router) routes(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/admin/api/routing/live" {
		w.Header().Set("Cache-Control", "no-store")
	}
	routes, err := rt.Catalog(r.Context())
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	q := r.URL.Query()
	path := r.URL.Path
	if strings.HasSuffix(path, "/detail") {
		model := strings.TrimSpace(q.Get("modelId"))
		if !validRouteID(model, 200) {
			httpapi.Fail(w, 400, "invalid_model_route_model", "对外模型 ID 无效")
			return
		}
		route := routes[model]
		if route == nil || !route.Mapped && len(route.preferred) == 0 {
			httpapi.Fail(w, 404, "model_route_not_found", "对外模型不存在")
			return
		}
		httpapi.JSON(w, 200, route.view(true, false))
		return
	}
	if strings.HasSuffix(path, "/live") {
		rt.liveRouting(w, r, routes)
		return
	}
	options := strings.HasSuffix(path, "/options")
	query := strings.TrimSpace(q.Get("q"))
	if !options && query != "" && !validRouteID(query, 200) {
		httpapi.Fail(w, 400, "invalid_model_route_query", "模型路由搜索条件无效")
		return
	}
	ids := []string{}
	for id, route := range routes {
		if route.Mapped && options || !options && (route.Mapped || len(route.preferred) > 0) && strings.Contains(strings.ToLower(id), strings.ToLower(query)) {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	offset = max(0, min(offset, len(ids)))
	if options {
		offset = 0
		limit = len(ids)
	}
	items := []fields{}
	for _, id := range ids[offset:min(offset+limit, len(ids))] {
		items = append(items, routes[id].view(false, options))
	}
	if options {
		httpapi.JSON(w, 200, fields{"models": items})
		return
	}
	httpapi.JSON(w, 200, fields{"items": items, "total": len(ids), "offset": offset, "limit": limit})
}
