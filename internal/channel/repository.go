package channel

import (
	"context"
	"database/sql"
	"encoding/json"
	"strings"

	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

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

func scanChannel(row store.Scanner) (Channel, error) {
	var c Channel
	var protocols string
	var auth, urls, overrides, headers, quota, models, keys, policy []byte
	if err := row.Scan(&c.ID, &c.Name, &c.BaseURL, &c.AuthType, &protocols, &c.Enabled, &c.CreatedAt, &c.UpdatedAt,
		&auth, &urls, &overrides, &c.RequestPassthrough, &headers, &c.ResponsesWebSocket, &c.ModelMappingRevision,
		&quota, &c.Quota.Ciphertext, &c.Quota.Nonce, &policy, &c.KeyDisablePolicyRevision, &models, &keys); err != nil {
		return c, err
	}
	c.Protocols = strings.Split(protocols, ",")
	c.Models = []string{}
	c.Keys = []Key{}
	c.EgressProxies = []EgressProxy{}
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
	c.RequestOverrides = DefaultOverrides()
	var storedKeys []struct {
		Key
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
	c.Quota.ApplyDefaults()
	for _, model := range c.ModelMappings {
		c.Models = append(c.Models, model.UpstreamModel)
	}
	for _, data := range storedKeys {
		k := data.Key
		k.Ciphertext, k.Nonce = data.Ciphertext, data.Nonce
		k.CredentialSet = k.Ciphertext != ""
		k.RateLimit.ResetRevision = data.ResetRevision
		k.DailyUsage.USDCost = "0"
		if k.Quota != nil {
			k.Quota.Ciphertext, k.Quota.Nonce = data.QuotaCiphertext, data.QuotaNonce
			k.Quota.ApplyDefaults()
		}
		c.CredentialSet = c.CredentialSet || k.CredentialSet
		c.Keys = append(c.Keys, k)
	}
	return c, nil
}

func LoadAll(ctx context.Context, db interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
}) ([]Channel, error) {
	rows, err := db.QueryContext(ctx, channelSelect+" ORDER BY c.name,c.id")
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

func Load(ctx context.Context, db *sql.DB, id string) (Channel, error) {
	return scanChannel(db.QueryRowContext(ctx, channelSelect+" AND c.id=$1", id))
}

func Lock(ctx context.Context, tx *sql.Tx, id string) (Channel, error) {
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
