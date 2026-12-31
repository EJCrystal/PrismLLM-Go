package routing

import (
	"cmp"
	"slices"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/client"
)

type Preview struct {
	Candidates []Candidate
	Excluded   []string
	Reason     string
}

func (c Candidate) Label() string {
	return c.Channel.Name + " · " + c.Key.Name + " · " + c.Upstream
}

// Preview explains the configured route before checking live admission limits.
func (r *Route) Preview(p string, caller *client.Key, now int64) Preview {
	out := Preview{Excluded: []string{}}
	if r == nil {
		out.Reason = "模型未配置"
		return out
	}
	channels := make([]*channel.Channel, 0, len(r.channels))
	for _, ch := range r.channels {
		channels = append(channels, ch)
	}
	slices.SortFunc(channels, func(a, b *channel.Channel) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	var configured, hasGrants, withGrants, withoutGrants routeAvailability
	for _, ch := range channels {
		for _, m := range ch.ModelMappings {
			if m.PublicID() != r.model {
				continue
			}
			proto := modelProtocols(ch.Protocols, m.Protocols)
			mismatch := ch.RequestPassthrough && m.UpstreamModel != r.model
			canConvert := !ch.RequestPassthrough && len(proto) > 0
			compatible := slices.Contains(proto, p) || canConvert
			strictAllowed := !caller.AccessPolicy.StrictPassthrough || ch.RequestPassthrough
			configured.add(mismatch, compatible)
			if caller.AllowsChannel(ch.ID) && strictAllowed && !caller.RequiresCredentialGrant() {
				withoutGrants.add(mismatch, compatible)
			}
			for i := range ch.Keys {
				k := &ch.Keys[i]
				if !slices.Contains(k.Models, m.UpstreamModel) {
					continue
				}
				if ch.Enabled || caller.AllowsChannel(ch.ID) {
					hasGrants.present = true
				}
				allowed := caller.AllowsCredential(ch.ID, k.ID)
				if allowed && strictAllowed {
					withGrants.add(mismatch, compatible)
				}
				policy := r.policy[keyRef(ch.ID, k.ID)]
				c := Candidate{Channel: ch, Key: k, Upstream: m.UpstreamModel, Protocols: proto,
					Policy: policy, rank: r.preferredRank(ch.ID, k.ID)}
				var reason string
				switch {
				case !caller.AllowsModel(r.model) || !allowed:
					reason = "不在授权范围"
				case !ch.Enabled:
					reason = "渠道停用"
				case !strictAllowed:
					reason = "严格透传要求开启渠道透传"
				case mismatch:
					reason = "透传要求模型同名"
				case !compatible:
					reason = "协议不兼容"
				case !k.Routable(now):
					reason = "上游密钥不可用"
				case policy.Disabled:
					reason = "模型路由未启用"
				}
				if reason == "" {
					out.Candidates = append(out.Candidates, c)
				} else {
					out.Excluded = append(out.Excluded, c.Label()+" · "+reason)
				}
			}
		}
	}
	authorized := withoutGrants
	if hasGrants.present {
		authorized = withGrants
	}
	switch {
	case configured.present && (!caller.AllowsModel(r.model) || !authorized.present):
		out.Reason = "访问范围或严格透传策略不允许"
	case authorized.present && !authorized.matches:
		out.Reason = "透传要求模型同名"
	case !authorized.present:
		out.Reason = "模型未配置"
	case !authorized.supports:
		out.Reason = "协议不兼容"
	case len(out.Candidates) == 0:
		out.Reason = "无可用的上游密钥"
	}
	slices.SortFunc(out.Candidates, func(a, b Candidate) int {
		return cmp.Or(cmp.Compare(a.rank, b.rank), cmp.Compare(a.Channel.Name, b.Channel.Name),
			cmp.Compare(a.Channel.ID, b.Channel.ID), cmp.Compare(a.Key.Name, b.Key.Name),
			cmp.Compare(a.Key.ID, b.Key.ID), cmp.Compare(a.Upstream, b.Upstream))
	})
	return out
}

type routeAvailability struct{ present, matches, supports bool }

func (r *routeAvailability) add(mismatch, compatible bool) {
	r.present = true
	r.matches = r.matches || !mismatch
	r.supports = r.supports || !mismatch && compatible
}
