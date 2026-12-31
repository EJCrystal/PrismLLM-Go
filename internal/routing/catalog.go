package routing

import (
	"context"
	"encoding/json"
	"slices"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
)

// Policy configures one credential for a public model.
type Policy struct {
	Weight   int
	Disabled bool
}

// Route holds the candidate pool and model mapping state for a public model.
type Route struct {
	Pool             []Candidate
	Mapped, Mismatch bool
	model            string
	preferred        []string
	revision         int64
	policy           map[string]Policy
}

// Candidate is one upstream model and credential pair in a route.
type Candidate struct {
	Channel   *channel.Channel
	Key       *channel.Key
	Upstream  string
	Protocols []string
	Target    string
	Policy    Policy
	Cooldown  Cooldown

	scope     string
	rank      int
	score     float64
	breakdown fields
}

func (c Candidate) ID() string { return candidateID(c.Channel.ID, c.Key.ID, c.Upstream) }

func (c Candidate) KeyRef() string { return keyRef(c.Channel.ID, c.Key.ID) }

// Selectable returns an empty string for an available candidate, or the reason it is unavailable.
func (c Candidate) Selectable() string {
	switch {
	case !c.Channel.Enabled:
		return "channel_disabled"
	case !c.Key.Routable(time.Now().UnixMilli()):
		return "credential_disabled"
	case len(c.Protocols) == 0:
		return "protocol_unsupported"
	}
	return ""
}

func (c Candidate) Supports(p string) bool {
	return slices.Contains(c.Protocols, p) || !c.Channel.RequestPassthrough && len(c.Protocols) > 0
}

func (c Candidate) identity() fields {
	return fields{
		"channelId": c.Channel.ID, "channelName": c.Channel.Name,
		"credentialId": c.Key.ID, "credentialName": c.Key.Name,
		"upstreamModel": c.Upstream, "credentialType": "static",
	}
}

// Catalog combines channel and credential assignments with the current route preferences.
func (rt *Router) Catalog(ctx context.Context) (map[string]*Route, error) {
	channels, err := channel.LoadAll(ctx, rt.db)
	if err != nil {
		return nil, err
	}
	routes := map[string]*Route{}
	routeFor := func(id string) *Route {
		if routes[id] == nil {
			routes[id] = &Route{model: id, preferred: []string{}, policy: map[string]Policy{}}
		}
		return routes[id]
	}
	rows, err := rt.db.QueryContext(ctx, `select p.model_id,p.revision,p.preferred_channel_ids,
        coalesce(q.credential_id,''),coalesce(q.weight,100),coalesce(q.disabled,false)
        from model_route_pins p left join model_route_credential_policies q using(model_id)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, preferred, key string
		var revision int64
		var policy Policy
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
				routeFor(m.PublicID()).Mismatch = true
				continue
			}
			route := routeFor(m.PublicID())
			route.Mapped = true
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
				route.Pool = append(route.Pool, Candidate{
					Channel: ch, Key: k, Upstream: m.UpstreamModel,
					Protocols: protocols, rank: rank, Policy: policy,
				})
			}
		}
	}
	for id, route := range routes {
		if !route.Mapped && !route.Mismatch && len(route.preferred) == 0 {
			delete(routes, id)
		}
	}
	return routes, nil
}
