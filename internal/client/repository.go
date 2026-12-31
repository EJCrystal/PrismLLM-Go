package client

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

// Read both mode flags and the selected associations in one statement. In
// particular, an allowlist stays restricted when its last target is deleted.
const keySelect = `SELECT id,name,key_prefix,enabled,expires_at,created_at,rotated_at,revoked_at,config_version,
    daily_request_limit,daily_token_limit,trim_scale(daily_usd_limit)::text,requests_per_minute,max_concurrent_requests,
    coalesce(daily_reset_timezone,'UTC'),coalesce(daily_reset_time,'00:00'),quota_reset_revision,
    ip_allowlist,ip_denylist,strict_passthrough,
    CASE WHEN access_channels_restricted THEN 'allowlist' WHEN access_channels_denied THEN 'denylist' ELSE 'unrestricted' END,
    CASE WHEN access_models_restricted THEN 'allowlist' WHEN access_models_denied THEN 'denylist' ELSE 'unrestricted' END,
    CASE WHEN access_channel_keys_restricted THEN 'allowlist' WHEN access_channel_keys_denied THEN 'denylist' ELSE 'unrestricted' END,
    to_json(ARRAY(SELECT channel_id FROM client_key_allowed_channels WHERE client_key_id=c.id AND c.access_channels_restricted
        UNION ALL SELECT channel_id FROM client_key_denied_channels WHERE client_key_id=c.id AND c.access_channels_denied ORDER BY 1)),
    to_json(ARRAY(SELECT model_id FROM client_key_allowed_models WHERE client_key_id=c.id AND c.access_models_restricted
        UNION ALL SELECT model_id FROM client_key_denied_models WHERE client_key_id=c.id AND c.access_models_denied ORDER BY 1)),
    to_json(ARRAY(SELECT json_build_object('channelId',channel_id,'keyId',key_id,'credentialType','static') FROM (
        SELECT channel_id,key_id FROM client_key_allowed_channel_keys WHERE client_key_id=c.id AND c.access_channel_keys_restricted
        UNION ALL SELECT channel_id,key_id FROM client_key_denied_channel_keys WHERE client_key_id=c.id AND c.access_channel_keys_denied
    ) grants ORDER BY channel_id,key_id)) FROM client_keys c `

func scanKey(row store.Scanner) (*Key, error) {
	c := &Key{}
	p := &c.AccessPolicy
	var allow, deny, channels, models, keys []byte
	err := row.Scan(&c.ID, &c.Name, &c.KeyPrefix, &c.Enabled, &c.ExpiresAt, &c.CreatedAt, &c.RotatedAt, &c.RevokedAt, &c.ConfigVersion,
		&c.DailyRequestLimit, &c.DailyTokenLimit, &c.DailyUSDLimit, &c.RequestsPerMinute, &c.MaxConcurrentRequests,
		&c.DailyResetTimezone, &c.DailyResetTime, &c.ResetRevision, &allow, &deny, &p.StrictPassthrough, &p.Channels.Mode, &p.Models.Mode, &p.ChannelKeys.Mode,
		&channels, &models, &keys)
	if err != nil {
		return nil, err
	}
	for _, field := range []struct {
		data   []byte
		target any
	}{
		{allow, &c.IPPolicy.Allowlist}, {deny, &c.IPPolicy.Denylist}, {channels, &p.Channels.IDs}, {models, &p.Models.IDs}, {keys, &p.ChannelKeys.Keys},
	} {
		if err := json.Unmarshal(field.data, field.target); err != nil {
			return nil, err
		}
	}
	c.Active = true
	c.QuotaUsage.DailyUSDCost = "0"
	return c, nil
}

// Lookup returns nil for unknown, expired, revoked or disabled caller keys.
func (s *Service) Lookup(ctx context.Context, rawKey string) (*Key, error) {
	c, err := scanKey(s.db.QueryRowContext(ctx, keySelect+`WHERE key_hash=$1 AND enabled AND revoked_at IS NULL
        AND (expires_at IS NULL OR expires_at>$2)`, credential.Hash(rawKey), time.Now().UnixMilli()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

// Find reads a caller key's saved configuration, including inactive keys.
func (s *Service) Find(ctx context.Context, id string) (*Key, error) {
	c, err := scanKey(s.db.QueryRowContext(ctx, keySelect+"WHERE id=$1", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

func (s *Service) loadUsage(ctx context.Context, clients []*Key, includePeriod bool) error {
	if len(clients) == 0 {
		return nil
	}
	ids := make([]string, 0, len(clients))
	for _, k := range clients {
		ids = append(ids, k.ID)
	}
	var revisions, periods []int64
	byID := make(map[string]*Key, len(clients))
	now, activity := s.activity.ClientActivity(ids)
	sampledAt := now.UnixMilli()
	for _, k := range clients {
		period, start, reset, err := config.DailyWindowBounds(now, k.DailyResetTimezone, k.DailyResetTime)
		if err != nil {
			return err
		}
		if includePeriod && (k.DailyTokenLimit != nil || k.DailyRequestLimit != nil || k.DailyUSDLimit != nil) {
			periodStart := max(start.UnixMilli(), k.CreatedAt)
			nextResetAt := reset.UnixMilli()
			k.QuotaUsage.SampledAt = &sampledAt
			k.QuotaUsage.PeriodStart = &periodStart
			k.QuotaUsage.NextResetAt = &nextResetAt
		}
		k.QuotaUsage.ConcurrentRequests = activity[k.ID].ConcurrentRequests
		k.QuotaUsage.CurrentMinuteRequests = activity[k.ID].CurrentMinuteRequests
		byID[k.ID] = k
		revisions = append(revisions, k.ResetRevision)
		periods = append(periods, period)
	}
	rows, err := s.db.QueryContext(ctx, `SELECT client_key_id,requests,tokens,trim_scale(usd_cost)::text FROM client_key_quota_usage
        JOIN unnest($1::varchar[],$2::bigint[],$3::bigint[]) AS targets(client_key_id,reset_revision,period) USING(client_key_id,reset_revision,period)`, ids, revisions, periods)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var u usage
		if err := rows.Scan(&id, &u.DailyRequests, &u.DailyTokens, &u.DailyUSDCost); err != nil {
			return err
		}
		usage := &byID[id].QuotaUsage
		usage.DailyRequests, usage.DailyTokens, usage.DailyUSDCost = u.DailyRequests, u.DailyTokens, u.DailyUSDCost
	}
	return rows.Err()
}
