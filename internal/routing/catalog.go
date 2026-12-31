package routing

import (
	"context"
	"database/sql"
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
	preferred        []routeTarget
	channels         map[string]*channel.Channel
	mappedChannels   map[string]bool
	resolved         bool
	revision         int64
	policy           map[string]Policy
}

const (
	maxRouteTargets = 3
	unpreferredRank = maxRouteTargets + 1
)

type routeTarget struct {
	ChannelID    string `json:"channelId"`
	CredentialID string `json:"credentialId,omitempty"`
}

func (t routeTarget) matches(channelID, credentialID string) bool {
	return t.ChannelID == channelID && (t.CredentialID == "" || t.CredentialID == credentialID)
}

func (r *Route) preferredRank(channelID, credentialID string) int {
	for i, target := range r.preferred {
		if target.matches(channelID, credentialID) {
			return i + 1
		}
	}
	return unpreferredRank
}

func preferredChannelIDs(targets []routeTarget) []string {
	ids := make([]string, 0, len(targets))
	for _, target := range targets {
		if !slices.Contains(ids, target.ChannelID) {
			ids = append(ids, target.ChannelID)
		}
	}
	return ids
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
	case c.Policy.Disabled:
		return "route_disabled"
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
	return loadCatalog(ctx, rt.db)
}

func loadCatalog(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) (map[string]*Route, error) {
	channels, err := channel.LoadAll(ctx, db)
	if err != nil {
		return nil, err
	}
	byChannel := make(map[string]*channel.Channel, len(channels))
	for i := range channels {
		byChannel[channels[i].ID] = &channels[i]
	}
	routes := map[string]*Route{}
	routeFor := func(id string) *Route {
		if routes[id] == nil {
			routes[id] = &Route{model: id, preferred: []routeTarget{}, channels: byChannel,
				mappedChannels: map[string]bool{}, policy: map[string]Policy{}}
		}
		return routes[id]
	}
	rows, err := db.QueryContext(ctx, `select p.model_id,p.revision,p.preferred_targets,
        coalesce(q.channel_id,''),coalesce(q.credential_id,''),coalesce(q.weight,100),coalesce(q.disabled,false)
        from model_route_pins p left join model_route_credential_policies q using(model_id)`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, preferred, channelID, key string
		var revision int64
		var policy Policy
		if err = rows.Scan(&id, &revision, &preferred, &channelID, &key, &policy.Weight, &policy.Disabled); err != nil {
			return nil, err
		}
		route := routeFor(id)
		route.revision = revision
		if err = json.Unmarshal([]byte(preferred), &route.preferred); err != nil {
			return nil, err
		}
		if key != "" {
			route.policy[keyRef(channelID, key)] = policy
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	for _, route := range routes {
		route.preferred = slices.DeleteFunc(route.preferred, func(target routeTarget) bool {
			return byChannel[target.ChannelID] == nil
		})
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
			route.mappedChannels[ch.ID] = true
			route.resolved = route.resolved || ch.Enabled
			protocols := modelProtocols(ch.Protocols, m.Protocols)
			for j := range ch.Keys {
				k := &ch.Keys[j]
				if !slices.Contains(k.Models, m.UpstreamModel) {
					continue
				}
				policy, ok := route.policy[keyRef(ch.ID, k.ID)]
				if !ok {
					policy.Weight = 100
				}
				route.Pool = append(route.Pool, Candidate{
					Channel: ch, Key: k, Upstream: m.UpstreamModel,
					Protocols: protocols, rank: route.preferredRank(ch.ID, k.ID), Policy: policy,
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

func modelProtocols(allowed, override []string) []string {
	protocols := []string{}
	selected := allowed
	if slices.ContainsFunc(override, func(p string) bool { return p != "" }) {
		selected = override
	}
	for _, p := range selected {
		if p != "" && slices.Contains(allowed, p) && !slices.Contains(protocols, p) {
			protocols = append(protocols, p)
		}
	}
	return protocols
}
