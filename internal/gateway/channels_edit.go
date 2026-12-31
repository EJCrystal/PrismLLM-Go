package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

type channelRequest struct {
	Name, BaseURL, Credential, AuthType    string
	Enabled                                *bool
	Protocols                              []string
	ProtocolAuthTypes, ProtocolBaseURLs    map[string]string
	Models                                 []string
	ModelMappings                          []ChannelModel
	ExpectedModelMappingRevision           *int64
	Keys                                   []channelKeyRequest
	EgressProxies                          []egressRequest
	RequestOverrides                       map[string]any
	RequestPassthrough, ResponsesWebSocket *bool
	RequestPassthroughHeaders              []string
	Quota                                  *quotaRequest
}

type channelKeyRequest struct {
	ID, Name, Credential, State, EgressProxyID string
	Models                                     []string
	StateVersion, ConfigVersion                *int64
	ClearEgressProxy                           bool
	AutoSyncModels                             *bool
	RateLimit                                  json.RawMessage
	Quota                                      *quotaRequest
	legacy                                     bool
}

type channelIssue struct {
	status        int
	code, message string
}

func (e channelIssue) Error() string      { return e.message }
func invalidChannel(message string) error { return channelIssue{400, "invalid_channel", message} }

func channelWriteError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	var issue channelIssue
	switch {
	case errors.As(err, &issue):
		fail(w, issue.status, issue.code, issue.message)
	case sqlStateIs(err, "23505"):
		fail(w, 409, "channel_name_exists", "渠道或密钥名称已存在")
	case sqlStateIs(err, "23503"):
		fail(w, 400, "invalid_channel_proxy", "密钥绑定的代理不存在或仍被使用")
	default:
		channelReadError(w, err)
	}
	return true
}

func knownProtocol(p string) bool {
	return p == "chat_completions" || p == "responses" || p == "messages" || p == "gemini"
}
func knownAuth(v string) bool { return v == "bearer" || v == "anthropic" || v == "google" }
func validBaseURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && len(v) <= 500
}

func distinctValues(values []string) []string {
	result := make([]string, 0, len(values))
	seen := map[string]bool{}
	for _, v := range values {
		v = strings.TrimSpace(v)
		if !seen[v] {
			result = append(result, v)
			seen[v] = true
		}
	}
	return result
}

func mergeChannel(c *Channel, req channelRequest) error {
	c.Name, c.BaseURL = req.Name, strings.TrimSpace(req.BaseURL)
	if !validName(c.Name) || !validBaseURL(c.BaseURL) {
		return invalidChannel("渠道名称或基础地址无效")
	}
	if req.ExpectedModelMappingRevision != nil && *req.ExpectedModelMappingRevision != c.ModelMappingRevision {
		return channelIssue{409, "channel_models_changed", "模型目录已变更，请刷新后重试"}
	}
	if req.Enabled != nil {
		c.Enabled = *req.Enabled
	}
	if req.AuthType != "" {
		c.AuthType = req.AuthType
	}
	if !knownAuth(c.AuthType) {
		return invalidChannel("鉴权方式必须是 bearer、anthropic 或 google")
	}
	if req.Protocols != nil {
		c.Protocols = distinctValues(req.Protocols)
	}
	if len(c.Protocols) == 0 {
		return invalidChannel("至少要启用一种协议")
	}
	for _, p := range c.Protocols {
		if !knownProtocol(p) {
			return invalidChannel("协议无效")
		}
	}
	if req.ProtocolAuthTypes != nil {
		c.ProtocolAuthTypes = req.ProtocolAuthTypes
	}
	for p, a := range c.ProtocolAuthTypes {
		if !knownProtocol(p) || !knownAuth(a) {
			return invalidChannel("协议鉴权方式无效")
		}
	}
	if req.ProtocolBaseURLs != nil {
		c.ProtocolBaseURLs = req.ProtocolBaseURLs
	}
	for p, u := range c.ProtocolBaseURLs {
		u = strings.TrimSpace(u)
		if !knownProtocol(p) || !validBaseURL(u) {
			return invalidChannel("协议基础地址无效")
		}
		c.ProtocolBaseURLs[p] = u
	}
	if req.RequestOverrides != nil {
		if err := validateChannelOverrides(req.RequestOverrides); err != nil {
			return channelIssue{400, "invalid_request_overrides", err.Error()}
		}
		c.RequestOverrides = req.RequestOverrides
	}
	if req.RequestPassthrough != nil {
		c.RequestPassthrough = *req.RequestPassthrough
	}
	if req.ResponsesWebSocket != nil {
		c.ResponsesWebSocket = *req.ResponsesWebSocket
	}
	if req.RequestPassthroughHeaders != nil {
		for i, v := range req.RequestPassthroughHeaders {
			name := strings.ToLower(strings.Trim(v, " \t"))
			if len(req.RequestPassthroughHeaders) > 64 || !allowedExtraHeader(name) {
				return channelIssue{400, "invalid_passthrough_headers", "额外透传请求头数量或名称无效"}
			}
			req.RequestPassthroughHeaders[i] = name
		}
		c.RequestPassthroughHeaders = distinctValues(req.RequestPassthroughHeaders)
	}
	return nil
}

func normalizeMappings(c Channel, req channelRequest) ([]ChannelModel, error) {
	mappings := req.ModelMappings
	if mappings == nil && req.Models == nil {
		mappings = c.ModelMappings
	}
	if mappings == nil {
		for _, name := range req.Models {
			m, _ := c.mapping(strings.TrimSpace(name))
			m.UpstreamModel = name
			mappings = append(mappings, m)
		}
	}
	output := []ChannelModel{}
	seen := map[string]bool{}
	for _, m := range mappings {
		m.UpstreamModel = strings.TrimSpace(m.UpstreamModel)
		m.CanonicalModelID = strings.TrimSpace(m.CanonicalModelID)
		if m.UpstreamModel == "" || utf8.RuneCountInString(m.UpstreamModel) > 200 || utf8.RuneCountInString(m.CanonicalModelID) > 200 {
			return nil, invalidChannel("模型名称无效")
		}
		if m.CanonicalModelID == "" {
			m.MappingSource = ""
		} else if m.MappingSource == "" {
			m.MappingSource = "manual"
		} else if m.MappingSource != "models_dev" && m.MappingSource != "manual" {
			return nil, invalidChannel("映射来源无效")
		}
		if m.Protocols == nil {
			old, _ := c.mapping(m.UpstreamModel)
			m.Protocols = old.Protocols
		}
		if len(m.Protocols) == 0 {
			m.Protocols = nil
		} else {
			m.Protocols = distinctValues(m.Protocols)
		}
		for _, p := range m.Protocols {
			if !slices.Contains(c.Protocols, p) {
				return nil, invalidChannel("模型协议必须在渠道协议范围内")
			}
		}
		if !seen[m.UpstreamModel] {
			output = append(output, m)
			seen[m.UpstreamModel] = true
		}
	}
	slices.SortFunc(output, func(a, b ChannelModel) int { return strings.Compare(a.UpstreamModel, b.UpstreamModel) })
	return output, nil
}

func (s *Server) saveChannel(w http.ResponseWriter, r *http.Request) {
	var req channelRequest
	if !decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if channelWriteError(w, err) {
		return
	}
	defer tx.Rollback()
	status := 200
	id := r.PathValue("id")
	if id == "" {
		status = 201
		id = newID()
		if !validName(req.Name) || !validBaseURL(strings.TrimSpace(req.BaseURL)) {
			fail(w, 400, "invalid_channel", "渠道名称或基础地址无效")
			return
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO channels(id,name,base_url,created_at,updated_at) VALUES($1,$2,$3,$4,$4)`, id, req.Name, strings.TrimSpace(req.BaseURL), nowMS())
		if channelWriteError(w, err) {
			return
		}
	}
	c, err := lockChannel(ctx, tx, id)
	if channelWriteError(w, err) || channelWriteError(w, mergeChannel(&c, req)) {
		return
	}
	mappings, err := normalizeMappings(c, req)
	if channelWriteError(w, err) {
		return
	}
	resetIDs, err := s.writeChannel(ctx, tx, c, req, mappings, status == 201)
	if channelWriteError(w, err) || channelWriteError(w, tx.Commit()) {
		return
	}
	for _, keyID := range resetIDs {
		if channelWriteError(w, s.clearCooldown(ctx, id, keyID, "")) {
			return
		}
	}
	s.respondChannel(w, r, id, status)
}

func (s *Server) writeChannel(ctx context.Context, tx *sql.Tx, c Channel, req channelRequest, mappings []ChannelModel, creating bool) ([]string, error) {
	if req.EgressProxies != nil {
		if err := s.importEgress(ctx, tx, c.ID, req.EgressProxies, req.Keys, creating); err != nil {
			return nil, err
		}
	}
	auth, _ := json.Marshal(c.ProtocolAuthTypes)
	urls, _ := json.Marshal(c.ProtocolBaseURLs)
	overrides, _ := json.Marshal(c.RequestOverrides)
	headers, _ := json.Marshal(c.RequestPassthroughHeaders)
	_, err := tx.ExecContext(ctx, `UPDATE channels SET name=$2,base_url=$3,auth_type=$4,protocols=$5,enabled=$6,
        protocol_auth_types=$7,protocol_base_urls=$8,request_overrides=$9,request_passthrough=$10,
        request_passthrough_headers=$11,responses_websocket=$12,updated_at=$13 WHERE id=$1`,
		c.ID, c.Name, c.BaseURL, c.AuthType, strings.Join(c.Protocols, ","), c.Enabled, string(auth), string(urls), string(overrides),
		c.RequestPassthrough, string(headers), c.ResponsesWebSocket, nowMS())
	if err != nil {
		return nil, err
	}
	if req.Quota != nil {
		if err := s.writeQuota(ctx, tx, c.ID, "", &c.Quota, *req.Quota); err != nil {
			return nil, err
		}
	}
	names := make([]string, 0, len(mappings))
	for _, m := range mappings {
		names = append(names, m.UpstreamModel)
	}
	if !reflect.DeepEqual(c.ModelMappings, mappings) {
		if err := replaceMappings(ctx, tx, c.ID, mappings, names); err != nil {
			return nil, err
		}
	}
	keys := req.Keys
	if len(keys) > 0 && req.Credential != "" {
		return nil, invalidChannel("keys 与 credential 不能同时提交")
	}
	if keys == nil || creating && len(keys) == 0 {
		if req.Credential == "" && (len(c.Keys) == 0 || req.Models == nil && req.ModelMappings == nil) {
			return nil, nil
		}
		if len(c.Keys) > 1 {
			return nil, invalidChannel("渠道已配置多个密钥，请显式提交 keys")
		}
		k := channelKeyRequest{Name: "默认密钥", Credential: req.Credential, Models: names, legacy: true}
		if len(c.Keys) == 1 {
			k.ID, k.Name = c.Keys[0].ID, c.Keys[0].Name
			if req.Models == nil && req.ModelMappings == nil {
				k.Models = c.Keys[0].Models
			}
		}
		keys = []channelKeyRequest{k}
	}
	if len(keys) == 0 {
		return nil, invalidChannel("渠道至少需要一个密钥")
	}
	seen := map[string]bool{}
	keep := []string{}
	for _, k := range keys {
		if !validName(k.Name) || seen[strings.TrimSpace(k.Name)] || k.ID != "" && slices.Contains(keep, k.ID) {
			return nil, invalidChannel("密钥名称无效或重复提交密钥")
		}
		seen[strings.TrimSpace(k.Name)] = true
		if k.ID != "" {
			if _, ok := c.key(k.ID); !ok {
				return nil, invalidChannel("密钥不属于该渠道")
			}
			keep = append(keep, k.ID)
		}
	}
	// Free the unique (channel_id,name) slots before applying renames, so even
	// swapping the names of two existing keys is one atomic edit.
	if _, err := tx.ExecContext(ctx, "DELETE FROM channel_keys WHERE channel_id=$1 AND NOT(id=ANY($2::varchar[]))", c.ID, keep); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE channel_keys SET name=gen_random_uuid()::text WHERE channel_id=$1", c.ID); err != nil {
		return nil, err
	}
	var resetIDs []string
	for _, reqKey := range keys {
		old, _ := c.key(reqKey.ID)
		reset, err := s.writeChannelKey(ctx, tx, c.ID, names, old, reqKey)
		if err != nil {
			return nil, err
		}
		if reset {
			resetIDs = append(resetIDs, old.ID)
		}
	}
	return resetIDs, nil
}

func replaceMappings(ctx context.Context, tx *sql.Tx, id string, mappings []ChannelModel, names []string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM channel_models WHERE channel_id=$1 AND catalog_active AND NOT(upstream_model=ANY($2::varchar[]))`, id, names); err != nil {
		return err
	}
	for _, m := range mappings {
		_, err := tx.ExecContext(ctx, `INSERT INTO channel_models(channel_id,upstream_model,canonical_model_id,mapping_source,protocols,created_at)
            VALUES($1,$2,nullif($3,''),nullif($4,''),nullif($5,''),$6)
            ON CONFLICT(channel_id,upstream_model) DO UPDATE SET catalog_active=true,canonical_model_id=excluded.canonical_model_id,
            mapping_source=excluded.mapping_source,protocols=excluded.protocols`, id, m.UpstreamModel, m.CanonicalModelID, m.MappingSource, strings.Join(m.Protocols, ","), nowMS())
		if err != nil {
			return err
		}
	}
	_, err := tx.ExecContext(ctx, "UPDATE channels SET model_mapping_revision=model_mapping_revision+1 WHERE id=$1", id)
	return err
}

func (s *Server) writeChannelKey(ctx context.Context, tx *sql.Tx, channelID string, models []string, k ChannelKey, req channelKeyRequest) (bool, error) {
	creating := k.ID == ""
	if req.StateVersion != nil && *req.StateVersion != k.StateVersion {
		return false, channelIssue{409, "channel_key_state_changed", "密钥状态已变更，请刷新后重试"}
	}
	if req.ConfigVersion != nil && *req.ConfigVersion != k.ConfigVersion {
		return false, channelIssue{409, "channel_key_config_changed", "密钥配置已变更，请刷新后重试"}
	}
	if req.State != "" && req.State != "ACTIVE" && req.State != "MANUAL_DISABLED" {
		return false, invalidChannel("密钥状态必须为 ACTIVE 或 MANUAL_DISABLED")
	}
	if creating {
		k.ID, k.State = newID(), "ACTIVE"
		k.RateLimit = Limits{DailyResetTimezone: "UTC", DailyResetTime: "00:00"}
	}
	if req.ClearEgressProxy && req.EgressProxyID != "" {
		return false, invalidChannel("不能同时绑定和清除出口代理")
	}
	if req.ClearEgressProxy || req.EgressProxyID != "" {
		if k.EgressProxyID != req.EgressProxyID {
			k.ModelsSyncedAt = nil
		}
		k.EgressProxyID = req.EgressProxyID
	}
	if req.AutoSyncModels != nil && k.AutoSyncModels != *req.AutoSyncModels {
		k.AutoSyncModels = *req.AutoSyncModels
		k.ModelsSyncedAt = nil
	}
	if req.Models != nil {
		k.Models = distinctValues(req.Models)
	}
	if len(k.Models) == 0 && creating && !req.legacy && !k.AutoSyncModels {
		return false, invalidChannel("新建密钥至少需要授权一个模型")
	}
	for _, name := range k.Models {
		if !slices.Contains(models, name) {
			return false, invalidChannel("密钥引用了未授权模型")
		}
	}
	changedCredential := strings.TrimSpace(req.Credential) != ""
	if creating && !changedCredential {
		return false, invalidChannel("新建密钥必须提供上游凭据")
	}
	if changedCredential {
		var err error
		k.ciphertext, k.nonce, err = s.seal(req.Credential, "")
		if err != nil {
			return false, err
		}
		k.ModelsSyncedAt = nil
	}
	previousState := k.State
	stateChanged := req.State != "" && req.State != k.State && !(k.State == "AUTO_PERMANENT" && req.State == "MANUAL_DISABLED")
	if stateChanged {
		k.State = req.State
	}
	reset := !creating && (stateChanged || changedCredential)
	if reset {
		k.StateVersion++
	}
	limits := k.RateLimit
	if string(req.RateLimit) == "null" && req.ConfigVersion != nil {
		limits = Limits{}
	}
	if req.RateLimit != nil && string(req.RateLimit) != "null" {
		if creating {
			limits.Active = true
		}
		if json.Unmarshal(req.RateLimit, &limits) != nil {
			return false, invalidChannel("密钥限流参数无效")
		}
	}
	if err := limits.validate(true); err != nil {
		return false, invalidChannel(err.Error())
	}
	var err error
	if creating {
		_, err = tx.ExecContext(ctx, `INSERT INTO channel_keys(id,channel_id,name,credential_ciphertext,credential_nonce,credential_key_version,
            state,egress_proxy_id,auto_sync_models,created_at,updated_at) VALUES($1,$2,$3,$4,$5,1,$6,nullif($7,''),$8,$9,$9)`,
			k.ID, channelID, strings.TrimSpace(req.Name), k.ciphertext, k.nonce, k.State, k.EgressProxyID, k.AutoSyncModels, nowMS())
	} else {
		_, err = tx.ExecContext(ctx, `UPDATE channel_keys SET name=$2,credential_ciphertext=$3,credential_nonce=$4,state=$5,
            egress_proxy_id=nullif($6,''),auto_sync_models=$7,updated_at=$8,state_version=$9,config_version=config_version+1,
            quota_reset_revision=$10,models_synced_at=$11,auto_disabled_at=CASE WHEN $12 THEN NULL ELSE auto_disabled_at END,
            auto_disable_until=CASE WHEN $12 THEN NULL ELSE auto_disable_until END,auto_disable_reason=CASE WHEN $12 THEN NULL ELSE auto_disable_reason END,
            probe_until=CASE WHEN $12 THEN NULL ELSE probe_until END WHERE id=$1`,
			k.ID, strings.TrimSpace(req.Name), k.ciphertext, k.nonce, k.State, k.EgressProxyID, k.AutoSyncModels, nowMS(), k.StateVersion, limits.nextRevision(k.RateLimit), k.ModelsSyncedAt, stateChanged)
	}
	if err != nil {
		return false, err
	}
	if !creating && stateChanged {
		if err := notifyKeyChange(ctx, tx, k.ID, previousState, "manual"); err != nil {
			return false, err
		}
	}
	if reset {
		if _, err := tx.ExecContext(ctx, "DELETE FROM channel_key_health WHERE key_id=$1", k.ID); err != nil {
			return false, err
		}
	}
	if err := replaceKeyModels(ctx, tx, k.ID, k.Models); err != nil {
		return false, err
	}
	if req.Quota != nil {
		if err := s.writeQuota(ctx, tx, channelID, k.ID, k.Quota, *req.Quota); err != nil {
			return false, err
		}
	}
	if req.RateLimit != nil {
		_, err = tx.ExecContext(ctx, `INSERT INTO channel_key_rate_limits(key_id,enabled,requests_per_minute,max_concurrent_requests,daily_request_limit,daily_token_limit,daily_usd_limit,daily_reset_timezone,daily_reset_time,updated_at)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(key_id) DO UPDATE SET enabled=$2,requests_per_minute=$3,max_concurrent_requests=$4,
            daily_request_limit=$5,daily_token_limit=$6,daily_usd_limit=$7,daily_reset_timezone=$8,daily_reset_time=$9,updated_at=$10`, k.ID, limits.Active,
			limits.RequestsPerMinute, limits.MaxConcurrentRequests, limits.DailyRequestLimit, limits.DailyTokenLimit, limits.DailyUSDLimit, limits.DailyResetTimezone, limits.DailyResetTime, nowMS())
	}
	return reset, err
}

func replaceKeyModels(ctx context.Context, tx *sql.Tx, id string, models []string) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM channel_key_models WHERE key_id=$1", id); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, "INSERT INTO channel_key_models(key_id,upstream_model,created_at) SELECT $1,unnest($2::varchar[]),$3", id, models, nowMS())
	return err
}

func (s *Server) deleteChannel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	result, err := s.db.ExecContext(r.Context(), "DELETE FROM channels WHERE id=$1 AND kind='custom'", id)
	if channelWriteError(w, err) {
		return
	}
	if n, _ := result.RowsAffected(); n == 0 {
		fail(w, 404, "channel_not_found", "渠道不存在")
		return
	}
	if channelWriteError(w, s.clearCooldown(r.Context(), id, "", "")) {
		return
	}
	w.WriteHeader(204)
}

func (s *Server) clearChannelCooldown(w http.ResponseWriter, r *http.Request) {
	var req struct{ Scope, KeyID, UpstreamModel string }
	if !decode(w, r, &req) {
		return
	}
	c, err := s.loadChannel(r.Context(), r.PathValue("id"))
	if channelReadError(w, err) {
		return
	}
	switch req.Scope {
	case "channel":
		req.KeyID, req.UpstreamModel = "", ""
	case "key", "candidate":
		if req.KeyID == "" || req.Scope == "candidate" && req.UpstreamModel == "" {
			fail(w, 400, "missing_cooldown_target", "缺少冷却目标")
			return
		}
		if _, ok := c.key(req.KeyID); !ok {
			fail(w, 404, "channel_key_not_found", "渠道密钥不存在")
			return
		}
		if req.Scope == "key" {
			req.UpstreamModel = ""
		}
	default:
		fail(w, 400, "invalid_cooldown_scope", "scope 必须为 channel、key 或 candidate")
		return
	}
	if err := s.clearCooldown(r.Context(), c.ID, req.KeyID, req.UpstreamModel); err != nil {
		fail(w, 503, "cooldown_persist_failed", "冷却状态持久化失败")
		return
	}
	w.WriteHeader(204)
}

var extraHeaderName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
