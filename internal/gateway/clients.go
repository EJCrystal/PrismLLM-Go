package gateway

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

type ClientKey struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	KeyPrefix     string `json:"keyPrefix"`
	Enabled       bool   `json:"enabled"`
	ExpiresAt     *int64 `json:"expiresAt"`
	CreatedAt     int64  `json:"createdAt"`
	RotatedAt     *int64 `json:"rotatedAt"`
	RevokedAt     *int64 `json:"revokedAt"`
	ConfigVersion int64  `json:"configVersion"`
	Limits
	AccessPolicy clientAccess `json:"accessPolicy"`
	IPPolicy     clientIPs    `json:"ipPolicy"`
	QuotaUsage   clientUsage  `json:"quotaUsage"`
}

type clientUsage struct {
	DailyTokens           int64  `json:"dailyTokens"`
	DailyUSDCost          string `json:"dailyUsdCost"`
	DailyRequests         int64  `json:"dailyRequests"`
	ConcurrentRequests    int    `json:"concurrentRequests"`
	CurrentMinuteRequests int    `json:"currentMinuteRequests"`
}

type clientAccess struct {
	Channels    idScope  `json:"channels"`
	Models      idScope  `json:"models"`
	ChannelKeys keyScope `json:"channelKeys"`
}

type idScope struct {
	Mode string   `json:"mode"`
	IDs  []string `json:"ids"`
}

type keyScope struct {
	Mode string  `json:"mode"`
	Keys []grant `json:"keys"`
}

type grant struct {
	ChannelID      string `json:"channelId"`
	KeyID          string `json:"keyId"`
	CredentialType string `json:"credentialType"`
}

type clientIPs struct {
	Allowlist []string `json:"allowlist"`
	Denylist  []string `json:"denylist"`
}

func allowsTarget(mode string, found bool) bool {
	return mode == "unrestricted" || mode == "allowlist" && found || mode == "denylist" && !found
}

func (s idScope) allows(id string) bool { return allowsTarget(s.Mode, slices.Contains(s.IDs, id)) }

func (k ClientKey) AllowsModel(model string) bool { return k.AccessPolicy.Models.allows(model) }

func (k ClientKey) AllowsRoute(channelID, keyID string) bool {
	scope := k.AccessPolicy.ChannelKeys
	return k.AccessPolicy.Channels.allows(channelID) && allowsTarget(scope.Mode, slices.Contains(scope.Keys, grant{channelID, keyID, "static"}))
}

func clientNetwork(raw string) (netip.Prefix, error) {
	if ip, err := netip.ParseAddr(raw); err == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		return netip.PrefixFrom(ip, ip.BitLen()), nil
	}
	return netip.ParsePrefix(raw)
}

func (k ClientKey) AllowsIP(ip string) bool {
	p := k.IPPolicy
	if len(p.Allowlist)+len(p.Denylist) == 0 {
		return true
	}
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	matches := func(rule string) bool {
		network, err := clientNetwork(rule)
		return err == nil && network.Contains(addr.Unmap())
	}
	return !slices.ContainsFunc(p.Denylist, matches) && (len(p.Allowlist) == 0 || slices.ContainsFunc(p.Allowlist, matches))
}

// Read both mode flags and the selected associations in one statement. In
// particular, an allowlist stays restricted when its last target is deleted.
const clientSelect = `SELECT id,name,key_prefix,enabled,expires_at,created_at,rotated_at,revoked_at,config_version,
    daily_request_limit,daily_token_limit,trim_scale(daily_usd_limit)::text,requests_per_minute,max_concurrent_requests,
    coalesce(daily_reset_timezone,'UTC'),coalesce(daily_reset_time,'00:00'),quota_reset_revision,
    ip_allowlist,ip_denylist,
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

func scanClient(row recordScanner) (*ClientKey, error) {
	c := &ClientKey{}
	p := &c.AccessPolicy
	var allow, deny, channels, models, keys []byte
	err := row.Scan(&c.ID, &c.Name, &c.KeyPrefix, &c.Enabled, &c.ExpiresAt, &c.CreatedAt, &c.RotatedAt, &c.RevokedAt, &c.ConfigVersion,
		&c.DailyRequestLimit, &c.DailyTokenLimit, &c.DailyUSDLimit, &c.RequestsPerMinute, &c.MaxConcurrentRequests,
		&c.DailyResetTimezone, &c.DailyResetTime, &c.ResetRevision, &allow, &deny, &p.Channels.Mode, &p.Models.Mode, &p.ChannelKeys.Mode,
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

func (s *Server) lookupClient(ctx context.Context, rawKey string) (*ClientKey, error) {
	c, err := scanClient(s.db.QueryRowContext(ctx, clientSelect+`WHERE key_hash=$1 AND enabled AND revoked_at IS NULL
        AND (expires_at IS NULL OR expires_at>$2)`, hashKey(rawKey), nowMS()))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return c, err
}

func (s *Server) listClients(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.QueryContext(r.Context(), clientSelect+"ORDER BY created_at DESC,id")
	if err != nil {
		dbError(w, err)
		return
	}
	defer rows.Close()
	clients := []*ClientKey{}
	for rows.Next() {
		c, err := scanClient(rows)
		if err != nil {
			dbError(w, err)
			return
		}
		clients = append(clients, c)
	}
	if err := rows.Err(); err != nil {
		dbError(w, err)
		return
	}
	if err := s.loadClientUsage(r.Context(), clients); err != nil {
		dbError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, 200, clients)
}

func (s *Server) loadClientUsage(ctx context.Context, clients []*ClientKey) error {
	if len(clients) == 0 {
		return nil
	}
	var ids []string
	var revisions, periods []int64
	byID := map[string]*ClientKey{}
	now := time.Now()
	for _, k := range clients {
		period, _, err := dailyWindow(now, k.DailyResetTimezone, k.DailyResetTime)
		if err != nil {
			return err
		}
		k.QuotaUsage.ConcurrentRequests = s.inFlight(k.ID)
		k.QuotaUsage.CurrentMinuteRequests = s.minuteRequests(k.ID)
		byID[k.ID] = k
		ids = append(ids, k.ID)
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
		var u clientUsage
		if err := rows.Scan(&id, &u.DailyRequests, &u.DailyTokens, &u.DailyUSDCost); err != nil {
			return err
		}
		u.ConcurrentRequests = byID[id].QuotaUsage.ConcurrentRequests
		u.CurrentMinuteRequests = byID[id].QuotaUsage.CurrentMinuteRequests
		byID[id].QuotaUsage = u
	}
	return rows.Err()
}

func generateClientKey() string {
	var b [32]byte
	rand.Read(b[:])
	return "sk-gw-" + base64.RawURLEncoding.EncodeToString(b[:])
}

func (s *Server) saveClient(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	edit := id == "" || r.Method == http.MethodPut
	var raw json.RawMessage
	if edit && !decode(w, r, &raw) {
		return
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		dbError(w, err)
		return
	}
	defer tx.Rollback()
	var key string
	var c *ClientKey
	status := 200
	if id == "" {
		id, key, status = newID(), generateClientKey(), 201
		_, err = tx.ExecContext(ctx, `INSERT INTO client_keys(id,name,key_hash,key_prefix,created_at) VALUES($1,'',$2,$3,$4)`, id, hashKey(key), key[:12], nowMS())
		if err != nil {
			dbError(w, err)
			return
		}
	}
	var lockedID string
	err = tx.QueryRowContext(ctx, "SELECT id FROM client_keys WHERE id=$1 FOR UPDATE", id).Scan(&lockedID)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "client_key_not_found", "调用方密钥不存在")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	c, err = scanClient(tx.QueryRowContext(ctx, clientSelect+"WHERE id=$1", id))
	if err != nil {
		dbError(w, err)
		return
	}
	switch {
	case r.Method == http.MethodDelete:
		_, err = tx.ExecContext(ctx, "DELETE FROM client_keys WHERE id=$1", id)
		status = 204
	case r.Pattern == "POST /admin/api/client-keys/{id}/revoke":
		_, err = tx.ExecContext(ctx, "UPDATE client_keys SET enabled=false,revoked_at=coalesce(revoked_at,$1) WHERE id=$2", nowMS(), id)
	case c.RevokedAt != nil:
		fail(w, 409, "client_key_revoked", "调用方密钥已撤销，不能修改或轮换")
		return
	case edit:
		if !editClient(w, ctx, tx, c, raw, status == 201) {
			return
		}
	default:
		key = generateClientKey()
		_, err = tx.ExecContext(ctx, "UPDATE client_keys SET key_hash=$1,key_prefix=$2,rotated_at=$3 WHERE id=$4", hashKey(key), key[:12], nowMS(), id)
	}
	if err != nil {
		dbError(w, err)
		return
	}
	if status != 204 {
		c, err = scanClient(tx.QueryRowContext(ctx, clientSelect+"WHERE id=$1", id))
		if err != nil {
			dbError(w, err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		dbError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if status == 204 {
		w.WriteHeader(status)
		return
	}
	if key != "" {
		writeJSON(w, status, struct {
			*ClientKey
			Key string `json:"key"`
		}{c, key})
		return
	}
	if err := s.loadClientUsage(ctx, []*ClientKey{c}); err != nil {
		dbError(w, err)
		return
	}
	writeJSON(w, status, c)
}

// Only editable fields are decoded. Absent limits retain their previous values,
// while JSON null clears an individual limit. Scope changes replace all modes.
func editClient(w http.ResponseWriter, ctx context.Context, tx *sql.Tx, c *ClientKey, raw json.RawMessage, create bool) bool {
	var req struct {
		Name          string
		Enabled       *bool
		ExpiresAt     json.RawMessage
		ConfigVersion *int64
		AccessPolicy  *clientAccess
		IPPolicy      *clientIPs
	}
	limits := c.Limits
	if json.Unmarshal(raw, &req) != nil || json.Unmarshal(raw, &limits) != nil || !validName(req.Name) {
		fail(w, 400, "invalid_client_key", "密钥名称或参数无效")
		return false
	}
	if req.ConfigVersion != nil && *req.ConfigVersion != c.ConfigVersion {
		fail(w, 409, "client_key_update_conflict", "调用方密钥配置已变化，请刷新后重试")
		return false
	}
	if req.Enabled != nil {
		c.Enabled = *req.Enabled
	}
	if req.ExpiresAt != nil && (json.Unmarshal(req.ExpiresAt, &c.ExpiresAt) != nil || c.ExpiresAt != nil && *c.ExpiresAt <= nowMS()) {
		fail(w, 400, "invalid_client_key", "过期时间必须晚于当前时间")
		return false
	}
	if err := limits.validate(false); err != nil {
		fail(w, 400, "invalid_client_key", err.Error())
		return false
	}
	if req.IPPolicy != nil {
		c.IPPolicy = *req.IPPolicy
		for _, rules := range []*[]string{&c.IPPolicy.Allowlist, &c.IPPolicy.Denylist} {
			*rules = append([]string{}, (*rules)...)
			for i, raw := range *rules {
				rule := strings.TrimSpace(raw)
				if _, err := clientNetwork(rule); err != nil || len(rule) > 64 || len(*rules) > 256 {
					fail(w, 400, "invalid_client_key_ip_policy", "IP 规则必须为合法的 IP 地址或 CIDR，每份名单最多 256 条")
					return false
				}
				(*rules)[i] = rule
			}
		}
	}
	if req.AccessPolicy != nil {
		if !replaceClientAccess(w, ctx, tx, c, *req.AccessPolicy) {
			return false
		}
	}
	if !create {
		c.ConfigVersion++
	}
	allow, _ := json.Marshal(c.IPPolicy.Allowlist)
	deny, _ := json.Marshal(c.IPPolicy.Denylist)
	_, err := tx.ExecContext(ctx, `UPDATE client_keys SET name=$2,enabled=$3,expires_at=$4,daily_request_limit=$5,daily_token_limit=$6,
        daily_usd_limit=$7,requests_per_minute=$8,max_concurrent_requests=$9,daily_reset_timezone=$10,daily_reset_time=$11,
        quota_reset_revision=$12,config_version=$13,ip_allowlist=$14,ip_denylist=$15 WHERE id=$1`,
		c.ID, req.Name, c.Enabled, c.ExpiresAt, limits.DailyRequestLimit, limits.DailyTokenLimit, limits.DailyUSDLimit, limits.RequestsPerMinute,
		limits.MaxConcurrentRequests, limits.DailyResetTimezone, limits.DailyResetTime, limits.nextRevision(c.Limits), c.ConfigVersion, string(allow), string(deny))
	if err != nil {
		dbError(w, err)
		return false
	}
	return true
}

func validName(name string) bool {
	return strings.TrimSpace(name) != "" && utf8.RuneCountInString(name) <= 100
}

func (l Limits) nextRevision(old Limits) int64 {
	if l.DailyResetTimezone != old.DailyResetTimezone || l.DailyResetTime != old.DailyResetTime {
		return old.ResetRevision + 1
	}
	return old.ResetRevision
}

var dailyAmount = regexp.MustCompile(`^[0-9]{1,10}([.][0-9]{1,8})?$`)

func (l *Limits) validate(channel bool) error {
	if l.DailyResetTimezone == "" {
		l.DailyResetTimezone = "UTC"
	}
	if l.DailyResetTime == "" {
		l.DailyResetTime = "00:00"
	}
	if _, _, err := dailyWindow(time.Now(), l.DailyResetTimezone, l.DailyResetTime); err != nil || len(l.DailyResetTimezone) > 64 || len(l.DailyResetTime) != 5 {
		return errors.New("每日重置时区或时间无效")
	}
	if l.DailyUSDLimit != nil {
		v := strings.TrimSpace(*l.DailyUSDLimit)
		if v == "" {
			l.DailyUSDLimit = nil
		} else if dailyAmount.MatchString(v) {
			l.DailyUSDLimit = &v
		} else {
			return errors.New("每日费用必须为非负数，最多 10 位整数和 8 位小数")
		}
	}
	if l.DailyRequestLimit != nil && *l.DailyRequestLimit < 0 || l.DailyTokenLimit != nil && *l.DailyTokenLimit < 0 {
		return errors.New("每日上限必须是非负整数")
	}
	if v := l.MaxConcurrentRequests; v != nil && (*v <= 0 || channel && *v > 100000) {
		return errors.New("最大并发请求数无效")
	}
	if v := l.RequestsPerMinute; v != nil && (*v < 0 || channel && (*v == 0 || *v > 1000000)) {
		return errors.New("每分钟请求数无效")
	}
	if channel && l.Active && l.RequestsPerMinute == nil && l.MaxConcurrentRequests == nil && l.DailyRequestLimit == nil && l.DailyTokenLimit == nil && l.DailyUSDLimit == nil {
		return errors.New("启用时至少需要配置一项限额")
	}
	return nil
}

func validScope(mode string, n int) bool {
	return mode == "allowlist" || mode == "denylist" || mode == "unrestricted" && n == 0
}

func replaceClientAccess(w http.ResponseWriter, ctx context.Context, tx *sql.Tx, c *ClientKey, p clientAccess) bool {
	invalid := func(msg string) bool { fail(w, 400, "invalid_client_key_access_policy", msg); return false }
	if !validScope(p.Channels.Mode, len(p.Channels.IDs)) || !validScope(p.Models.Mode, len(p.Models.IDs)) || !validScope(p.ChannelKeys.Mode, len(p.ChannelKeys.Keys)) {
		return invalid("访问范围模式无效或不限制模式的名单非空")
	}
	var keyChannels, keys []string
	for _, key := range p.ChannelKeys.Keys {
		if key.CredentialType != "" && key.CredentialType != "static" || p.ChannelKeys.Mode == "allowlist" && !p.Channels.allows(key.ChannelID) {
			return invalid("凭据类型无效或不属于允许的渠道")
		}
		keyChannels = append(keyChannels, key.ChannelID)
		keys = append(keys, key.KeyID)
	}
	for _, model := range p.Models.IDs {
		if strings.TrimSpace(model) == "" || utf8.RuneCountInString(model) > 200 {
			return invalid("模型 ID 长度无效")
		}
		if c.AccessPolicy.Models.Mode == p.Models.Mode && slices.Contains(c.AccessPolicy.Models.IDs, model) {
			continue
		}
		var exists bool
		err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT FROM channel_models m JOIN channels ch ON ch.id=m.channel_id AND ch.kind='custom'
            WHERE m.catalog_active AND coalesce(m.canonical_model_id,m.upstream_model)=$1 AND ($2 OR
            EXISTS(SELECT FROM channel_key_models km JOIN channel_keys k ON k.id=km.key_id
                WHERE k.channel_id=m.channel_id AND km.upstream_model=m.upstream_model)))`, model, p.Models.Mode == "denylist").Scan(&exists)
		if err != nil {
			dbError(w, err)
			return false
		}
		if !exists {
			return invalid("访问范围新增模型缺少有效的渠道映射或候选密钥")
		}
	}
	_, err := tx.ExecContext(ctx, `UPDATE client_keys SET access_channels_restricted=$2,access_models_restricted=$3,access_channel_keys_restricted=$4,
        access_channels_denied=$5,access_models_denied=$6,access_channel_keys_denied=$7 WHERE id=$1`, c.ID,
		p.Channels.Mode == "allowlist", p.Models.Mode == "allowlist", p.ChannelKeys.Mode == "allowlist",
		p.Channels.Mode == "denylist", p.Models.Mode == "denylist", p.ChannelKeys.Mode == "denylist")
	if err != nil {
		dbError(w, err)
		return false
	}
	// Table names only come from these fixed enum values, never request data.
	for _, list := range []struct{ mode, prefix string }{{"allowlist", "client_key_allowed_"}, {"denylist", "client_key_denied_"}} {
		for _, dimension := range []string{"channels", "models", "channel_keys"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+list.prefix+dimension+" WHERE client_key_id=$1", c.ID); err != nil {
				dbError(w, err)
				return false
			}
		}
		if p.Channels.Mode == list.mode {
			_, err = tx.ExecContext(ctx, "INSERT INTO "+list.prefix+"channels(client_key_id,channel_id) SELECT $1,unnest($2::varchar[]) ON CONFLICT DO NOTHING", c.ID, p.Channels.IDs)
		}
		if err == nil && p.Models.Mode == list.mode {
			_, err = tx.ExecContext(ctx, "INSERT INTO "+list.prefix+"models(client_key_id,model_id) SELECT $1,unnest($2::varchar[]) ON CONFLICT DO NOTHING", c.ID, p.Models.IDs)
		}
		if err == nil && p.ChannelKeys.Mode == list.mode {
			_, err = tx.ExecContext(ctx, "INSERT INTO "+list.prefix+"channel_keys(client_key_id,channel_id,key_id) SELECT $1,unnest($2::varchar[]),unnest($3::varchar[]) ON CONFLICT DO NOTHING", c.ID, keyChannels, keys)
		}
		if err != nil {
			if sqlStateIs(err, "23503") || sqlStateIs(err, "22001") {
				return invalid("渠道或渠道凭据不存在，或不属于指定渠道")
			}
			dbError(w, err)
			return false
		}
	}
	return true
}

func sqlStateIs(err error, state string) bool {
	var pg interface{ SQLState() string }
	return errors.As(err, &pg) && pg.SQLState() == state
}
