package routing

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

func (route *Route) view(detail, options bool) fields {
	var pin any
	if len(route.preferred) > 0 {
		pin = route.preferred[0]
	}
	view := fields{"modelId": route.model, "revision": route.revision, "pinnedChannelId": pin, "preferredChannelIds": route.preferred}
	entries := []fields{}
	seen := map[string]fields{}
	available := 0
	for _, c := range route.Pool {
		row := seen[c.Key.ID]
		if row == nil {
			reason := c.Selectable()
			row = fields{"channelId": c.Channel.ID, "credentialId": c.Key.ID, "credentialType": "static", "selectable": reason == ""}
			if reason != "" {
				row["reason"] = reason
			} else {
				available++
			}
			if detail {
				row["channelName"] = c.Channel.Name
				row["credentialName"] = c.Key.Name
				row["routeWeight"] = c.Policy.Weight
				row["routeDisabled"] = c.Policy.Disabled
				row["upstreamModels"] = []string{}
				row["protocols"] = []string{}
			}
			entries = append(entries, row)
			seen[c.Key.ID] = row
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
	switch {
	case detail:
		view["availableCredentials"] = entries
		view["effectiveRevision"] = route.revision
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
	routes, err := rt.Catalog(r.Context())
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	q := r.URL.Query()
	path := r.URL.Path
	if strings.HasSuffix(path, "/detail") {
		route := routes[q.Get("modelId")]
		if route == nil {
			httpapi.Fail(w, 404, "model_not_found", "找不到模型")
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
	ids := []string{}
	for id, route := range routes {
		if (!options || route.Mapped) && strings.Contains(strings.ToLower(id), strings.ToLower(q.Get("q"))) {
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

func (rt *Router) editRoute(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ModelID, ChannelID, CredentialID, CredentialType string
		PinnedChannelID                                  *string
		PreferredChannelIDs                              []string
		ExpectedRevision                                 int64
		Weight                                           int
		Disabled                                         bool
	}
	if !httpapi.Decode(w, r, &input) {
		return
	}
	ctx := r.Context()
	routes, err := rt.Catalog(ctx)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	route := routes[strings.TrimSpace(input.ModelID)]
	if route == nil {
		httpapi.Fail(w, 404, "model_not_found", "找不到模型")
		return
	}
	policy := strings.HasSuffix(r.URL.Path, "/credential-policy")
	if policy {
		assigned := slices.ContainsFunc(route.Pool, func(c Candidate) bool {
			return c.Channel.ID == input.ChannelID && c.Key.ID == input.CredentialID
		})
		if input.CredentialType != "static" || input.Weight < 1 || input.Weight > 100 || !assigned {
			httpapi.Fail(w, 400, "invalid_route_policy", "凭据或权重无效")
			return
		}
	} else {
		preferred := input.PreferredChannelIDs
		if preferred == nil && input.PinnedChannelID != nil {
			preferred = []string{*input.PinnedChannelID}
		}
		for i, id := range preferred {
			selectable := slices.ContainsFunc(route.Pool, func(c Candidate) bool {
				return c.Channel.ID == id && c.Selectable() == ""
			})
			if len(preferred) > 3 || slices.Contains(preferred[:i], id) || !selectable {
				httpapi.Fail(w, 400, "invalid_model_route_pin", "首选渠道无效")
				return
			}
		}
		route.preferred = append([]string{}, preferred...)
	}
	var first *string
	if len(route.preferred) > 0 {
		first = &route.preferred[0]
	}
	data, _ := json.Marshal(route.preferred)
	tx, err := rt.db.BeginTx(ctx, nil)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer tx.Rollback()
	_, err = tx.ExecContext(ctx, `insert into model_route_pins(model_id,updated_at) values($1,$2)
        on conflict do nothing`, route.model, time.Now().UnixMilli())
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	err = tx.QueryRowContext(ctx, `update model_route_pins set pinned_channel_id=$2,
        preferred_channel_ids=$3,revision=revision+1,updated_at=$4
        where model_id=$1 and revision=$5 returning revision`,
		route.model, first, string(data), time.Now().UnixMilli(), input.ExpectedRevision).Scan(&route.revision)
	if errors.Is(err, sql.ErrNoRows) {
		httpapi.Fail(w, 409, "model_route_pin_revision_changed", "路由已变化，请刷新后再保存")
		return
	}
	if err == nil && policy {
		_, err = tx.ExecContext(ctx, `insert into model_route_credential_policies(model_id,channel_id,credential_id,weight,disabled) values($1,$2,$3,$4,$5)
        on conflict(model_id,channel_id,credential_id) do update set weight=excluded.weight,disabled=excluded.disabled`,
			route.model, input.ChannelID, input.CredentialID, input.Weight, input.Disabled)
		for i, c := range route.Pool {
			if c.Key.ID == input.CredentialID {
				route.Pool[i].Policy = Policy{input.Weight, input.Disabled}
			}
		}
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	admin.Audit(r, "model_route.pin.update", "model", route.model, input)
	httpapi.JSON(w, 200, route.view(true, false))
}
