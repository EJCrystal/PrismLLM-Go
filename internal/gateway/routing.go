package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type fields = map[string]any

type routePolicy struct {
	Weight   int
	Disabled bool
}
type modelRoute struct {
	model            string
	preferred        []string
	revision         int64
	policy           map[string]routePolicy
	pool             []candidate
	mapped, mismatch bool
}
type candidate struct {
	channel       *Channel
	key           *ChannelKey
	upstream      string
	protocols     []string
	target        string
	rank          int
	policy        routePolicy
	cooldown      int64
	reason, scope string
	score         float64
	breakdown     fields
}

func (c candidate) id() string { return "kc:" + c.channel.ID + ":" + c.key.ID + ":" + c.upstream }
func (c candidate) selectable() string {
	switch {
	case !c.channel.Enabled:
		return "channel_disabled"
	case !c.key.Routable(nowMS()):
		return "credential_disabled"
	case len(c.protocols) == 0:
		return "protocol_unsupported"
	}
	return ""
}
func (c candidate) supports(p string) bool {
	return slices.Contains(c.protocols, p) || !c.channel.RequestPassthrough && len(c.protocols) > 0
}
func (c candidate) identity() fields {
	return fields{"channelId": c.channel.ID, "channelName": c.channel.Name, "credentialId": c.key.ID, "credentialName": c.key.Name, "upstreamModel": c.upstream, "credentialType": "static"}
}

func (s *Server) catalog(ctx context.Context) (map[string]*modelRoute, error) {
	channels, err := s.loadChannels(ctx)
	if err != nil {
		return nil, err
	}
	routes := map[string]*modelRoute{}
	routeFor := func(id string) *modelRoute {
		if routes[id] == nil {
			routes[id] = &modelRoute{model: id, preferred: []string{}, policy: map[string]routePolicy{}}
		}
		return routes[id]
	}
	rows, err := s.db.QueryContext(ctx, `select p.model_id,p.revision,p.preferred_channel_ids,coalesce(q.credential_id,''),coalesce(q.weight,100),coalesce(q.disabled,false)
        from model_route_pins p left join model_route_credential_policies q using(model_id)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, preferred, key string
		var revision int64
		var policy routePolicy
		if err = rows.Scan(&id, &revision, &preferred, &key, &policy.Weight, &policy.Disabled); err != nil {
			return nil, err
		}
		route := routeFor(id)
		route.revision = revision
		if err = json.Unmarshal([]byte(preferred), &route.preferred); err != nil {
			return nil, err
		}
		if key != "" {
			route.policy[key] = policy
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for i := range channels {
		ch := &channels[i]
		for _, m := range ch.ModelMappings {
			if ch.RequestPassthrough && m.PublicID() != m.UpstreamModel {
				routeFor(m.PublicID()).mismatch = true
				continue
			}
			route := routeFor(m.PublicID())
			route.mapped = true
			rank := slices.Index(route.preferred, ch.ID)
			if rank < 0 {
				rank = 3
			}
			protocols := ch.Protocols
			if len(m.Protocols) > 0 {
				protocols = m.Protocols
			}
			for j := range ch.Keys {
				k := &ch.Keys[j]
				if !slices.Contains(k.Models, m.UpstreamModel) {
					continue
				}
				policy, ok := route.policy[k.ID]
				if !ok {
					policy.Weight = 100
				}
				route.pool = append(route.pool, candidate{channel: ch, key: k, upstream: m.UpstreamModel, protocols: protocols, rank: rank, policy: policy})
			}
		}
	}
	for id, route := range routes {
		if !route.mapped && !route.mismatch && len(route.preferred) == 0 {
			delete(routes, id)
		}
	}
	return routes, nil
}

func (route *modelRoute) view(detail, options bool) fields {
	var pin any
	if len(route.preferred) > 0 {
		pin = route.preferred[0]
	}
	view := fields{"modelId": route.model, "revision": route.revision, "pinnedChannelId": pin, "preferredChannelIds": route.preferred}
	entries := []fields{}
	seen := map[string]fields{}
	available := 0
	for _, c := range route.pool {
		row := seen[c.key.ID]
		if row == nil {
			reason := c.selectable()
			row = fields{"channelId": c.channel.ID, "credentialId": c.key.ID, "credentialType": "static", "selectable": reason == ""}
			if reason != "" {
				row["reason"] = reason
			} else {
				available++
			}
			if detail {
				row["channelName"] = c.channel.Name
				row["credentialName"] = c.key.Name
				row["routeWeight"] = c.policy.Weight
				row["routeDisabled"] = c.policy.Disabled
				row["upstreamModels"] = []string{}
				row["protocols"] = []string{}
			}
			entries = append(entries, row)
			seen[c.key.ID] = row
		}
		if detail {
			row["upstreamModels"] = append(row["upstreamModels"].([]string), c.upstream)
			for _, p := range c.protocols {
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
func (s *Server) registerRouting(m *http.ServeMux) {
	m.HandleFunc("GET /admin/api/occupancy", func(w http.ResponseWriter, r *http.Request) { writeJSON(w, 200, s.occupancy()) })
	for _, p := range []string{"/model-routes", "/model-routes/options", "/model-routes/detail", "/routing/live"} {
		m.HandleFunc("GET /admin/api"+p, s.routes)
	}
	m.HandleFunc("PUT /admin/api/model-routes", s.editRoute)
	m.HandleFunc("PUT /admin/api/model-routes/credential-policy", s.editRoute)
}
func (s *Server) routes(w http.ResponseWriter, r *http.Request) {
	routes, err := s.catalog(r.Context())
	if err != nil {
		dbError(w, err)
		return
	}
	q := r.URL.Query()
	path := r.URL.Path
	if strings.HasSuffix(path, "/detail") {
		route := routes[q.Get("modelId")]
		if route == nil {
			fail(w, 404, "model_not_found", "找不到模型")
			return
		}
		writeJSON(w, 200, route.view(true, false))
		return
	}
	if strings.HasSuffix(path, "/live") {
		s.liveRouting(w, r, routes)
		return
	}
	options := strings.HasSuffix(path, "/options")
	ids := []string{}
	for id, route := range routes {
		if (!options || route.mapped) && strings.Contains(strings.ToLower(id), strings.ToLower(q.Get("q"))) {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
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
		writeJSON(w, 200, fields{"models": items})
		return
	}
	writeJSON(w, 200, fields{"items": items, "total": len(ids), "offset": offset, "limit": limit})
}
func (s *Server) editRoute(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ModelID, ChannelID, CredentialID, CredentialType string
		PinnedChannelID                                  *string
		PreferredChannelIDs                              []string
		ExpectedRevision                                 int64
		Weight                                           int
		Disabled                                         bool
	}
	if !decode(w, r, &input) {
		return
	}
	ctx := r.Context()
	routes, err := s.catalog(ctx)
	if err != nil {
		dbError(w, err)
		return
	}
	route := routes[strings.TrimSpace(input.ModelID)]
	if route == nil {
		fail(w, 404, "model_not_found", "找不到模型")
		return
	}
	policy := strings.HasSuffix(r.URL.Path, "/credential-policy")
	if policy {
		if input.CredentialType != "static" || input.Weight < 1 || input.Weight > 100 || !slices.ContainsFunc(route.pool, func(c candidate) bool { return c.channel.ID == input.ChannelID && c.key.ID == input.CredentialID }) {
			fail(w, 400, "invalid_route_policy", "凭据或权重无效")
			return
		}
	} else {
		preferred := input.PreferredChannelIDs
		if preferred == nil && input.PinnedChannelID != nil {
			preferred = []string{*input.PinnedChannelID}
		}
		for i, id := range preferred {
			if len(preferred) > 3 || slices.Contains(preferred[:i], id) || !slices.ContainsFunc(route.pool, func(c candidate) bool { return c.channel.ID == id && c.selectable() == "" }) {
				fail(w, 400, "invalid_model_route_pin", "首选渠道无效")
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
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		dbError(w, err)
		return
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `insert into model_route_pins(model_id,updated_at) values($1,$2) on conflict do nothing`, route.model, nowMS()); err != nil {
		dbError(w, err)
		return
	}
	err = tx.QueryRowContext(ctx, `update model_route_pins set pinned_channel_id=$2,preferred_channel_ids=$3,revision=revision+1,updated_at=$4 where model_id=$1 and revision=$5 returning revision`, route.model, first, string(data), nowMS(), input.ExpectedRevision).Scan(&route.revision)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 409, "model_route_pin_revision_changed", "路由已变化，请刷新后再保存")
		return
	}
	if err == nil && policy {
		_, err = tx.ExecContext(ctx, `insert into model_route_credential_policies(model_id,channel_id,credential_id,weight,disabled) values($1,$2,$3,$4,$5)
        on conflict(model_id,channel_id,credential_id) do update set weight=excluded.weight,disabled=excluded.disabled`, route.model, input.ChannelID, input.CredentialID, input.Weight, input.Disabled)
		for i, c := range route.pool {
			if c.key.ID == input.CredentialID {
				route.pool[i].policy = routePolicy{input.Weight, input.Disabled}
			}
		}
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		dbError(w, err)
		return
	}
	s.audit(r, "model_route.pin.update", "model", route.model, input)
	writeJSON(w, 200, route.view(true, false))
}

type rateState struct {
	active, requests int
	minute           int64
	last             time.Time
	tokens           float64
	channel          string
	models           map[string]int
}
type affinityBinding struct {
	id      string
	expires int64
}
type sample struct {
	count, successes, slow int
	duration, first        int64
	last                   fields
}
type historySample struct {
	count            int
	success, latency float64
}
type routerState struct {
	sync.Mutex
	rates    map[string]*rateState
	samples  map[string]*sample
	history  map[string]historySample
	traces   []fields
	bindings map[string]affinityBinding
	changes  atomic.Uint64
	seq      uint64
	instance string
}

func (s *Server) inFlight(id string) int {
	rt := &s.routing
	rt.Lock()
	defer rt.Unlock()
	if state := rt.rates[id]; state != nil {
		return state.active
	}
	return 0
}
func (s *Server) minuteRequests(id string) int {
	rt := &s.routing
	rt.Lock()
	defer rt.Unlock()
	if state := rt.rates[id]; state != nil && state.minute == time.Now().Unix()/60 {
		return state.requests
	}
	return 0
}

// Caller RPM resets at UTC minute boundaries. Each upstream has a continuously refilled bucket.
func (s *Server) admit(id, channel, model string, limit Limits) (func(), string, int) {
	rt := &s.routing
	rt.Lock()
	defer rt.Unlock()
	now := time.Now()
	if rt.rates == nil {
		rt.rates = map[string]*rateState{}
	}
	st := rt.rates[id]
	if st == nil {
		st = &rateState{models: map[string]int{}, channel: channel}
		rt.rates[id] = st
	}
	if st.minute != now.Unix()/60 {
		st.minute = now.Unix() / 60
		st.requests = 0
	}
	if channel == "" || limit.Active {
		if n := limit.MaxConcurrentRequests; n != nil && st.active >= *n {
			return nil, "concurrency_limit_exceeded", 1
		}
		if n := limit.RequestsPerMinute; n != nil && *n > 0 {
			if channel == "" {
				if st.requests >= *n {
					return nil, "rate_limit_exceeded", 60 - now.Second()
				}
			} else {
				rpm := float64(*n)
				st.tokens = min(rpm, st.tokens+now.Sub(st.last).Minutes()*rpm)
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
	return func() {
		rt.Lock()
		defer rt.Unlock()
		st.active--
		st.models[model]--
		if st.models[model] == 0 {
			delete(st.models, model)
		}
		rt.changes.Add(1)
	}, "", 0
}
func (s *Server) occupancy() fields {
	rt := &s.routing
	rt.Lock()
	defer rt.Unlock()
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
	return fields{"sampledAt": nowMS(), "channels": channels, "clientKeys": clients}
}
func (s *Server) metrics(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; version=0.0.4")
	ready := 0
	if !s.stopping.Load() && s.db.PingContext(r.Context()) == nil {
		ready = 1
	}
	fmt.Fprintf(w, "prism_gateway_database_ready %d\nprism_gateway_requests_total %d\nprism_gateway_failures_total %d\nprism_gateway_dropped_logs_total %d\n", ready, s.requests.Load(), s.failures.Load(), s.dropped.Load())
}
