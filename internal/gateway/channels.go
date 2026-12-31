package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
)

type Limits struct {
	Active                bool    `json:"enabled"`
	RequestsPerMinute     *int    `json:"requestsPerMinute"`
	MaxConcurrentRequests *int    `json:"maxConcurrentRequests"`
	DailyRequestLimit     *int64  `json:"dailyRequestLimit"`
	DailyTokenLimit       *int64  `json:"dailyTokenLimit"`
	DailyUSDLimit         *string `json:"dailyUsdLimit"`
	DailyResetTimezone    string  `json:"dailyResetTimezone"`
	DailyResetTime        string  `json:"dailyResetTime"`
	ResetRevision         int64   `json:"-"`
}

type Channel struct {
	ID                        string            `json:"id"`
	Name                      string            `json:"name"`
	BaseURL                   string            `json:"baseUrl"`
	AuthType                  string            `json:"authType"`
	ProtocolAuthTypes         map[string]string `json:"protocolAuthTypes"`
	ProtocolBaseURLs          map[string]string `json:"protocolBaseUrls"`
	Protocols                 []string          `json:"protocols"`
	Enabled                   bool              `json:"enabled"`
	CredentialSet             bool              `json:"credentialSet"`
	CreatedAt                 int64             `json:"createdAt"`
	UpdatedAt                 int64             `json:"updatedAt"`
	Models                    []string          `json:"models"`
	ModelMappings             []ChannelModel    `json:"modelMappings"`
	ModelMappingRevision      int64             `json:"modelMappingRevision"`
	Keys                      []ChannelKey      `json:"keys"`
	EgressProxies             []egressProxy     `json:"egressProxies"`
	RequestOverrides          map[string]any    `json:"requestOverrides"`
	RequestPassthrough        bool              `json:"requestPassthrough"`
	RequestPassthroughHeaders []string          `json:"requestPassthroughHeaders"`
	ResponsesWebSocket        bool              `json:"responsesWebSocket"`
	Quota                     channelQuota      `json:"quota"`
	KeyDisablePolicySet       bool              `json:"keyDisablePolicySet"`
	KeyDisableMode            string            `json:"keyDisableMode"`
	KeyDisablePolicy          json.RawMessage   `json:"-"`
	KeyDisablePolicyRevision  int64             `json:"-"`
}

type ChannelModel struct {
	UpstreamModel    string   `json:"upstreamModel"`
	CanonicalModelID string   `json:"canonicalModelId,omitempty"`
	MappingSource    string   `json:"mappingSource,omitempty"`
	Protocols        []string `json:"protocols"`
}

func (m ChannelModel) PublicID() string {
	if m.CanonicalModelID != "" {
		return m.CanonicalModelID
	}
	return m.UpstreamModel
}

type ChannelKey struct {
	ID                string        `json:"id"`
	Name              string        `json:"name"`
	EgressProxyID     string        `json:"egressProxyId,omitempty"`
	State             string        `json:"state"`
	CredentialSet     bool          `json:"credentialSet"`
	Models            []string      `json:"models"`
	RateLimit         Limits        `json:"rateLimit"`
	DailyUsage        keyUsage      `json:"dailyUsage"`
	StateVersion      int64         `json:"stateVersion"`
	ConfigVersion     int64         `json:"configVersion"`
	AutoDisableUntil  *int64        `json:"autoDisableUntil"`
	ProbeUntil        *int64        `json:"probeUntil"`
	AutoDisableReason string        `json:"autoDisableReason,omitempty"`
	Quota             *channelQuota `json:"quota"`
	AutoSyncModels    bool          `json:"autoSyncModels"`
	ModelsSyncedAt    *int64        `json:"modelsSyncedAt"`
	ciphertext, nonce string
}

type keyUsage struct {
	Requests int64  `json:"requests"`
	Tokens   int64  `json:"tokens"`
	USDCost  string `json:"usdCost"`
}

func (k ChannelKey) Routable(now int64) bool {
	return k.State == "ACTIVE" || k.State == "AUTO_TEMPORARY" && k.AutoDisableUntil != nil &&
		*k.AutoDisableUntil <= now && (k.ProbeUntil == nil || *k.ProbeUntil <= now)
}

func (s *Server) credential(k ChannelKey) (string, error) {
	return s.open(k.ciphertext, k.nonce, "")
}

func (c Channel) key(id string) (ChannelKey, bool) {
	for _, k := range c.Keys {
		if k.ID == id {
			return k, true
		}
	}
	return ChannelKey{}, false
}

func (c Channel) mapping(model string) (ChannelModel, bool) {
	for _, m := range c.ModelMappings {
		if m.UpstreamModel == model {
			return m, true
		}
	}
	return ChannelModel{}, false
}

func (s *Server) registerChannels(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/api/channels", s.listChannels)
	mux.HandleFunc("POST /admin/api/channels", s.saveChannel)
	mux.HandleFunc("PUT /admin/api/channels/{id}", s.saveChannel)
	mux.HandleFunc("DELETE /admin/api/channels/{id}", s.deleteChannel)
	mux.HandleFunc("GET /admin/api/channels/{id}/key-disable-policy", s.channelPolicy)
	mux.HandleFunc("PUT /admin/api/channels/{id}/key-disable-policy", s.channelPolicy)
	mux.HandleFunc("POST /admin/api/channels/{id}/cooldown/clear", s.clearChannelCooldown)
	mux.HandleFunc("GET /admin/api/channels/{id}/models", s.discoverModels)
	mux.HandleFunc("POST /admin/api/channels/model-discovery", s.discoverModels)
	mux.HandleFunc("POST /admin/api/channels/{id}/keys/{keyId}/models/refresh", s.refreshKeyModels)
	mux.HandleFunc("POST /admin/api/channels/{id}/probe-protocols", s.probeProtocols)
	mux.HandleFunc("POST /admin/api/channels/{id}/model-test", s.testModel)
	mux.HandleFunc("GET /admin/api/quota-providers", quotaProviders)
	mux.HandleFunc("PUT /admin/api/channels/{id}/quota-settings", s.saveChannelQuota)
	mux.HandleFunc("PUT /admin/api/channels/{id}/keys/{keyId}/quota-settings", s.saveChannelQuota)
	mux.HandleFunc("POST /admin/api/channels/{id}/quota", s.queryChannelQuota)
	mux.HandleFunc("POST /admin/api/channels/{id}/keys/{keyId}/quota", s.queryChannelQuota)
	mux.HandleFunc("GET /admin/api/client-keys", s.listClients)
	mux.HandleFunc("POST /admin/api/client-keys", s.saveClient)
	mux.HandleFunc("PUT /admin/api/client-keys/{id}", s.saveClient)
	mux.HandleFunc("POST /admin/api/client-keys/{id}/rotate", s.saveClient)
	mux.HandleFunc("POST /admin/api/client-keys/{id}/revoke", s.saveClient)
	mux.HandleFunc("DELETE /admin/api/client-keys/{id}", s.saveClient)
	mux.HandleFunc("GET /admin/api/egress-proxies", s.listEgress)
	mux.HandleFunc("POST /admin/api/egress-proxies", s.saveEgress)
	mux.HandleFunc("PUT /admin/api/egress-proxies/{id}", s.saveEgress)
	mux.HandleFunc("DELETE /admin/api/egress-proxies/{id}", s.deleteEgress)
	mux.HandleFunc("POST /admin/api/egress-proxies/{id}/test", s.testEgress)
}

// One snapshot covers channels, model mappings, credential assignments, and their
// rate policies. Avoid exposing encrypted columns in any admin response.
const channelSelect = `SELECT c.id,c.name,c.base_url,c.auth_type,c.protocols,c.enabled,c.created_at,c.updated_at,
    c.protocol_auth_types,c.protocol_base_urls,c.request_overrides,c.request_passthrough,
    c.request_passthrough_headers,c.responses_websocket,c.model_mapping_revision,
    c.quota_settings,c.quota_credential_ciphertext,c.quota_credential_nonce,
    c.key_disable_policy,c.key_disable_policy_revision,
    coalesce((SELECT json_agg(json_build_object('upstreamModel',m.upstream_model,'canonicalModelId',m.canonical_model_id,
        'mappingSource',m.mapping_source,'protocols',string_to_array(m.protocols,',')) ORDER BY m.upstream_model)
        FROM channel_models m WHERE m.channel_id=c.id AND m.catalog_active),'[]'),
    coalesce((SELECT json_agg(json_build_object('id',k.id,'name',k.name,'egressProxyId',k.egress_proxy_id,
        'state',k.state,'stateVersion',k.state_version,'configVersion',k.config_version,
        'autoDisableUntil',k.auto_disable_until,'probeUntil',k.probe_until,'autoDisableReason',k.auto_disable_reason,
        'autoSyncModels',k.auto_sync_models,'modelsSyncedAt',k.models_synced_at,
        'ciphertext',k.credential_ciphertext,'nonce',k.credential_nonce,'resetRevision',k.quota_reset_revision,
        'quota',q.settings::json,'quotaCiphertext',q.credential_ciphertext,'quotaNonce',q.credential_nonce,
        'rateLimit',json_build_object('enabled',r.enabled,'requestsPerMinute',r.requests_per_minute,
            'maxConcurrentRequests',r.max_concurrent_requests,'dailyRequestLimit',r.daily_request_limit,
            'dailyTokenLimit',r.daily_token_limit,'dailyUsdLimit',trim_scale(r.daily_usd_limit)::text,
            'dailyResetTimezone',coalesce(r.daily_reset_timezone,'UTC'),'dailyResetTime',coalesce(r.daily_reset_time,'00:00')),
        'models',ARRAY(SELECT m.upstream_model FROM channel_key_models m WHERE m.key_id=k.id ORDER BY m.upstream_model)
        ) ORDER BY k.name,k.id) FROM channel_keys k
        LEFT JOIN channel_key_rate_limits r ON r.key_id=k.id LEFT JOIN channel_key_quota_settings q ON q.key_id=k.id
        WHERE k.channel_id=c.id),'[]')
    FROM channels c WHERE c.kind='custom' `

type recordScanner interface{ Scan(...any) error }

func scanChannel(row recordScanner) (Channel, error) {
	var c Channel
	var protocols string
	var auth, urls, overrides, headers, quota, models, keys, policy []byte
	if err := row.Scan(&c.ID, &c.Name, &c.BaseURL, &c.AuthType, &protocols, &c.Enabled, &c.CreatedAt, &c.UpdatedAt,
		&auth, &urls, &overrides, &c.RequestPassthrough, &headers, &c.ResponsesWebSocket, &c.ModelMappingRevision,
		&quota, &c.Quota.ciphertext, &c.Quota.nonce, &policy, &c.KeyDisablePolicyRevision, &models, &keys); err != nil {
		return c, err
	}
	c.Protocols = strings.Split(protocols, ",")
	c.Models = []string{}
	c.Keys = []ChannelKey{}
	c.EgressProxies = []egressProxy{}
	c.KeyDisablePolicy = policy
	c.KeyDisablePolicySet = len(policy) > 0
	c.KeyDisableMode = "inherit"
	if c.KeyDisablePolicySet {
		var settings struct{ Enabled bool }
		if err := json.Unmarshal(policy, &settings); err != nil {
			return c, err
		}
		c.KeyDisableMode = "disabled"
		if settings.Enabled {
			c.KeyDisableMode = "custom"
		}
	}
	c.RequestOverrides = defaultChannelOverrides()
	var storedKeys []struct {
		ChannelKey
		Ciphertext, Nonce, QuotaCiphertext, QuotaNonce string
		ResetRevision                                  int64
	}
	for _, field := range []struct {
		data   []byte
		target any
	}{
		{auth, &c.ProtocolAuthTypes}, {urls, &c.ProtocolBaseURLs}, {overrides, &c.RequestOverrides},
		{headers, &c.RequestPassthroughHeaders}, {quota, &c.Quota}, {models, &c.ModelMappings}, {keys, &storedKeys},
	} {
		if err := json.Unmarshal(field.data, field.target); err != nil {
			return c, err
		}
	}
	c.Quota.defaults()
	for _, model := range c.ModelMappings {
		c.Models = append(c.Models, model.UpstreamModel)
	}
	for _, data := range storedKeys {
		k := data.ChannelKey
		k.ciphertext, k.nonce = data.Ciphertext, data.Nonce
		k.CredentialSet = k.ciphertext != ""
		k.RateLimit.ResetRevision = data.ResetRevision
		k.DailyUsage.USDCost = "0"
		if k.Quota != nil {
			k.Quota.ciphertext, k.Quota.nonce = data.QuotaCiphertext, data.QuotaNonce
			k.Quota.defaults()
		}
		c.CredentialSet = c.CredentialSet || k.CredentialSet
		c.Keys = append(c.Keys, k)
	}
	return c, nil
}

func defaultChannelOverrides() map[string]any {
	return map[string]any{"inheritGlobal": true, "headerProfile": nil, "userAgent": nil, "headers": map[string]any{}, "protocols": map[string]any{}, "body": map[string]any{}, "extraBody": map[string]any{}}
}

func (s *Server) loadChannels(ctx context.Context) ([]Channel, error) {
	rows, err := s.db.QueryContext(ctx, channelSelect+" ORDER BY c.name,c.id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	channels := []Channel{}
	for rows.Next() {
		c, err := scanChannel(rows)
		if err != nil {
			return nil, err
		}
		channels = append(channels, c)
	}
	return channels, rows.Err()
}

func (s *Server) loadChannel(ctx context.Context, id string) (Channel, error) {
	return scanChannel(s.db.QueryRowContext(ctx, channelSelect+" AND c.id=$1", id))
}

func lockChannel(ctx context.Context, tx *sql.Tx, id string) (Channel, error) {
	// Re-read assignments after obtaining the parent lock so a concurrent edit
	// cannot silently replace keys, their grants, or model revisions.
	var lockedID string
	if err := tx.QueryRowContext(ctx, "SELECT id FROM channels WHERE id=$1 AND kind='custom' FOR UPDATE", id).Scan(&lockedID); err != nil {
		return Channel{}, err
	}
	if _, err := tx.ExecContext(ctx, "SELECT id FROM channel_keys WHERE channel_id=$1 ORDER BY id FOR UPDATE", id); err != nil {
		return Channel{}, err
	}
	return scanChannel(tx.QueryRowContext(ctx, channelSelect+" AND c.id=$1", id))
}

func channelReadError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "channel_not_found", "渠道不存在")
	} else {
		dbError(w, err)
	}
	return true
}

func (s *Server) listChannels(w http.ResponseWriter, r *http.Request) {
	channels, err := s.loadChannels(r.Context())
	if channelReadError(w, err) {
		return
	}
	s.respondChannels(w, r, channels, 200, false)
}

func (s *Server) respondChannel(w http.ResponseWriter, r *http.Request, id string, status int) {
	c, err := s.loadChannel(r.Context(), id)
	if channelReadError(w, err) {
		return
	}
	s.respondChannels(w, r, []Channel{c}, status, true)
}

func (s *Server) respondChannels(w http.ResponseWriter, r *http.Request, channels []Channel, status int, single bool) {
	ctx := r.Context()
	var ids []string
	var revisions, periods []int64
	byID := map[string]*ChannelKey{}
	needProxies := len(channels) > 0
	now := time.Now()
	for _, c := range channels {
		for i := range c.Keys {
			k := &c.Keys[i]
			l := k.RateLimit
			period, _, err := dailyWindow(now, l.DailyResetTimezone, l.DailyResetTime)
			if channelReadError(w, err) {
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
		if channelReadError(w, err) {
			return
		}
		defer rows.Close()
		for rows.Next() {
			var id string
			var u keyUsage
			if channelReadError(w, rows.Scan(&id, &u.Requests, &u.Tokens, &u.USDCost)) {
				return
			}
			byID[id].DailyUsage = u
		}
		if channelReadError(w, rows.Err()) {
			return
		}
	}
	if needProxies {
		proxies, err := s.egressPool(ctx, false)
		if channelReadError(w, err) {
			return
		}
		for i, c := range channels {
			for _, p := range proxies {
				if p.origin == c.ID || slices.ContainsFunc(c.Keys, func(k ChannelKey) bool { return k.EgressProxyID == p.ID }) {
					channels[i].EgressProxies = append(channels[i].EgressProxies, p)
				}
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	if single {
		writeJSON(w, status, channels[0])
		return
	}
	writeJSON(w, status, channels)
}
