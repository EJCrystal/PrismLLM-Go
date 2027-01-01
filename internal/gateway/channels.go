package gateway

import (
	"net/http"
	"slices"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

func (s *Server) credential(k channel.Key) (string, error) {
	return s.vault.Open(k.Ciphertext, k.Nonce, "")
}

func (s *Server) registerChannels(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/api/channels", s.listChannels)
	mux.HandleFunc("POST /admin/api/channels", s.saveChannel)
	mux.HandleFunc("PUT /admin/api/channels/{id}", s.saveChannel)
	mux.HandleFunc("PUT /admin/api/channels/{id}/enabled", s.setChannelEnabled)
	mux.HandleFunc("DELETE /admin/api/channels/{id}", s.deleteChannel)
	mux.HandleFunc("GET /admin/api/channels/{id}/key-disable-policy", s.channelPolicy)
	mux.HandleFunc("PUT /admin/api/channels/{id}/key-disable-policy", s.channelPolicy)
	mux.HandleFunc("POST /admin/api/channels/{id}/cooldown/clear", s.clearChannelCooldown)
	mux.HandleFunc("GET /admin/api/channels/{id}/models", s.discoverModels)
	mux.HandleFunc("POST /admin/api/channels/model-discovery", s.discoverModels)
	mux.HandleFunc("POST /admin/api/channels/{id}/keys/{keyId}/models/refresh", s.refreshKeyModels)
	mux.HandleFunc("POST /admin/api/channels/{id}/probe-protocols", s.probeProtocols)
	mux.HandleFunc("GET /admin/api/quota-providers", s.quotaProviders)
	mux.HandleFunc("PUT /admin/api/channels/{id}/quota-settings", s.saveChannelQuota)
	mux.HandleFunc("PUT /admin/api/channels/{id}/keys/{keyId}/quota-settings", s.saveChannelQuota)
	mux.HandleFunc("POST /admin/api/channels/{id}/quota", s.queryChannelQuota)
	mux.HandleFunc("POST /admin/api/channels/{id}/keys/{keyId}/quota", s.queryChannelQuota)
	mux.HandleFunc("GET /admin/api/egress-proxies", s.listEgress)
	mux.HandleFunc("POST /admin/api/egress-proxies", s.saveEgress)
	mux.HandleFunc("PUT /admin/api/egress-proxies/{id}", s.saveEgress)
	mux.HandleFunc("DELETE /admin/api/egress-proxies/{id}", s.deleteEgress)
	mux.HandleFunc("POST /admin/api/egress-proxies/{id}/test", s.testEgress)
}

func (s *Server) listChannels(w http.ResponseWriter, r *http.Request) {
	channels, err := channel.LoadAll(r.Context(), s.db)
	if httpapi.ChannelReadError(w, err) {
		return
	}
	s.respondChannels(w, r, channels, 200, false)
}

func (s *Server) respondChannel(w http.ResponseWriter, r *http.Request, id string, status int) {
	c, err := channel.Load(r.Context(), s.db, id)
	if httpapi.ChannelReadError(w, err) {
		return
	}
	s.respondChannels(w, r, []channel.Channel{c}, status, true)
}

func (s *Server) respondChannels(w http.ResponseWriter, r *http.Request, channels []channel.Channel, status int, single bool) {
	ctx := r.Context()
	var ids []string
	var revisions, periods []int64
	byID := map[string]*channel.Key{}
	needProxies := len(channels) > 0
	now := time.Now()
	for _, c := range channels {
		for i := range c.Keys {
			k := &c.Keys[i]
			l := k.RateLimit
			period, _, err := config.DailyWindow(now, l.DailyResetTimezone, l.DailyResetTime)
			if httpapi.ChannelReadError(w, err) {
				return
			}
			byID[k.ID] = k
			ids = append(ids, k.ID)
			revisions = append(revisions, l.ResetRevision)
			periods = append(periods, period)
		}
	}
	if len(ids) > 0 {
		rows, err := s.db.QueryContext(ctx, `SELECT channel_key_id,requests,tokens,trim_scale(usd_cost)::text FROM channel_key_daily_usage
            JOIN unnest($1::varchar[],$2::bigint[],$3::bigint[]) AS targets(channel_key_id,reset_revision,period) USING(channel_key_id,reset_revision,period)`, ids, revisions, periods)
		if httpapi.ChannelReadError(w, err) {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var u channel.DailyUsage
			if httpapi.ChannelReadError(w, rows.Scan(&id, &u.Requests, &u.Tokens, &u.USDCost)) {
				return
			}
			byID[id].DailyUsage = u
		}
		if httpapi.ChannelReadError(w, rows.Err()) {
			return
		}
	}
	if needProxies {
		proxies, err := s.egressPool(ctx, false)
		if httpapi.ChannelReadError(w, err) {
			return
		}
		for i, c := range channels {
			for _, p := range proxies {
				if p.origin == c.ID || slices.ContainsFunc(c.Keys, func(k channel.Key) bool { return k.EgressProxyID == p.ID }) {
					channels[i].EgressProxies = append(channels[i].EgressProxies, p.EgressProxy)
				}
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	if single {
		httpapi.JSON(w, status, channels[0])
		return
	}
	httpapi.JSON(w, status, channels)
}
