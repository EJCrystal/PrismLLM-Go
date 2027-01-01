package gateway

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"golang.org/x/sync/singleflight"
)

type quotaRequest struct {
	channel.Quota
	Credential      string
	ClearCredential bool
}

func (s *Server) quotaProviders(w http.ResponseWriter, r *http.Request) {
	providers := []fields{
		{"id": "new-api", "displayName": "New API", "apiVersion": 1},
		{"id": "sub2api", "displayName": "Sub2API", "apiVersion": 1},
	}
	for _, p := range s.quotaPlugins.Plugins {
		providers = append(providers, fields{"id": p.ID, "displayName": p.DisplayName, "apiVersion": p.APIVersion})
	}
	httpapi.JSON(w, 200, providers)
}

var quotaProviderID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func (s *Server) writeQuota(ctx context.Context, tx *sql.Tx, channelID, keyID string, old *channel.Quota, input quotaRequest) (bool, error) {
	settings := input.Quota
	settings.ApplyDefaults()
	config, err := json.Marshal(settings.Config)
	if err != nil {
		return false, err
	}
	secret := strings.TrimSpace(input.Credential)
	if settings.ProviderID != "" && !quotaProviderID.MatchString(settings.ProviderID) || len(config) > 8192 ||
		settings.CredentialSource != "CHANNEL_KEY" && settings.CredentialSource != "DEDICATED" ||
		utf8.RuneCountInString(secret) > 4096 || strings.IndexFunc(secret, unicode.IsControl) >= 0 || input.ClearCredential && secret != "" {
		return false, channel.Issue{Status: 400, Code: "invalid_quota_settings", Message: "额度插件配置或凭据无效"}
	}
	var ciphertext, nonce string
	if secret != "" {
		ciphertext, nonce, err = s.vault.Seal(secret, "")
		if err != nil {
			return false, err
		}
	} else if !input.ClearCredential && old != nil {
		ciphertext, nonce = old.Ciphertext, old.Nonce
	}
	if old != nil && old.ProviderID == settings.ProviderID && old.CredentialSource == settings.CredentialSource &&
		reflect.DeepEqual(old.Config, settings.Config) && old.Ciphertext == ciphertext && old.Nonce == nonce {
		return false, nil
	}
	raw, err := json.Marshal(fields{"providerId": settings.ProviderID, "config": settings.Config, "credentialSource": settings.CredentialSource})
	if err != nil {
		return false, err
	}
	if keyID == "" {
		_, err = tx.ExecContext(ctx, `UPDATE channels SET quota_settings=$2,quota_credential_ciphertext=$3,quota_credential_nonce=$4,updated_at=$5 WHERE id=$1`,
			channelID, string(raw), ciphertext, nonce, time.Now().UnixMilli())
		return err == nil, err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO channel_key_quota_settings(key_id,settings,credential_ciphertext,credential_nonce,updated_at)
        VALUES($1,$2,$3,$4,$5) ON CONFLICT(key_id) DO UPDATE SET settings=excluded.settings,credential_ciphertext=excluded.credential_ciphertext,
        credential_nonce=excluded.credential_nonce,updated_at=excluded.updated_at`, keyID, string(raw), ciphertext, nonce, time.Now().UnixMilli())
	if err != nil {
		return false, err
	}
	_, err = tx.ExecContext(ctx, "UPDATE channels SET updated_at=$2 WHERE id=$1", channelID, time.Now().UnixMilli())
	return err == nil, err
}

func (s *Server) saveChannelQuota(w http.ResponseWriter, r *http.Request) {
	var input quotaRequest
	if !httpapi.Decode(w, r, &input) {
		return
	}
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if channel.WriteError(w, err) {
		return
	}
	defer tx.Rollback()
	c, err := channel.Lock(ctx, tx, r.PathValue("id"))
	if channel.WriteError(w, err) {
		return
	}
	old := &c.Quota
	keyID := r.PathValue("keyId")
	if keyID != "" {
		k, ok := c.Key(keyID)
		if !ok {
			httpapi.Fail(w, 404, "channel_key_not_found", "渠道密钥不存在")
			return
		}
		old = k.Quota
	}
	changed, err := s.writeQuota(ctx, tx, c.ID, keyID, old, input)
	if channel.WriteError(w, err) || channel.WriteError(w, updateChannelRevision(ctx, tx, c.ID, changed)) || channel.WriteError(w, tx.Commit()) {
		return
	}
	admin.Audit(r, "channel.quota.update", "channel", c.ID, fields{"keyId": keyID, "providerId": input.ProviderID})
	s.respondChannel(w, r, c.ID, 200)
}

type quotaTarget struct {
	channelID, keyID string
}

type cachedQuota struct {
	signature string
	at        time.Time
	result    fields
}

type channelQuotaCache struct {
	sync.Mutex
	inFlight singleflight.Group
	entries  map[quotaTarget]cachedQuota
	active   int
}

// The cache key includes the effective configuration and encrypted credential.
// Changing a key or its quota settings invalidates only the affected queries.
func (s *Server) queryChannelQuota(w http.ResponseWriter, r *http.Request) {
	c, err := channel.Load(r.Context(), s.db, r.PathValue("id"))
	if httpapi.ChannelReadError(w, err) {
		return
	}
	keyID := r.PathValue("keyId")
	if keyID != "" {
		k, ok := c.Key(keyID)
		if !ok {
			httpapi.Fail(w, 404, "channel_key_not_found", "渠道密钥不存在")
			return
		}
		c.Keys = []channel.Key{k}
		c.Quota = channel.Quota{}
		if k.Quota != nil {
			c.Quota = *k.Quota
		}
	}
	target := quotaTarget{c.ID, keyID}
	keys := quotaKeys(c, keyID, time.Now().UnixMilli())
	credentials := make([][4]string, 0, len(keys))
	for _, k := range keys {
		credentials = append(credentials, [4]string{k.ID, k.Name, k.Ciphertext, k.Nonce})
	}
	// Channel API serialization omits encrypted credentials.
	payload, _ := json.Marshal([]any{c.ID, keyID, c.BaseURL, c.AuthType, len(c.Keys), c.Quota, c.Quota.Ciphertext, c.Quota.Nonce, credentials})
	signature := credential.Hash(string(payload))
	cache := &s.channelQuotas
	response, err, _ := cache.inFlight.Do(signature, func() (any, error) {
		cache.Lock()
		if cached, ok := cache.entries[target]; ok && cached.signature == signature && time.Since(cached.at) < time.Minute {
			cache.Unlock()
			copy := maps.Clone(cached.result)
			copy["cached"] = true
			return copy, nil
		}
		out := quotaSnapshot(c, keyID)
		_, installed := s.quotaPlugins.Find(c.Quota.ProviderID)
		remote := installed || c.Quota.ProviderID == "new-api" || c.Quota.ProviderID == "sub2api"
		if remote {
			if cache.active >= 4 {
				cache.Unlock()
				maps.Copy(out, quotaFailure("ERROR", "额度查询繁忙，请稍后重试"))
				return out, nil
			}
			cache.active++
		}
		cache.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		s.queryQuotaProvider(ctx, c, keys, out)
		now := time.Now()
		out["checkedAt"] = now.UnixMilli()
		cache.Lock()
		defer cache.Unlock()
		if remote {
			cache.active--
		}
		if ctx.Err() == context.DeadlineExceeded {
			maps.Copy(out, quotaFailure("ERROR", "额度查询超时，请稍后重试"))
		}
		if ctx.Err() == nil {
			cache.put(target, cachedQuota{signature: signature, at: now, result: out})
		}
		return out, nil
	})
	if channel.WriteError(w, err) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, 200, response)
}

// put is called with the cache locked.
func (cache *channelQuotaCache) put(target quotaTarget, result cachedQuota) {
	if cache.entries == nil {
		cache.entries = make(map[quotaTarget]cachedQuota)
	}
	if _, exists := cache.entries[target]; !exists && len(cache.entries) >= 1024 {
		var oldest quotaTarget
		var at time.Time
		for key, entry := range cache.entries {
			if at.IsZero() || entry.at.Before(at) {
				oldest, at = key, entry.at
			}
		}
		delete(cache.entries, oldest)
	}
	cache.entries[target] = result
}

func quotaKeys(c channel.Channel, keyID string, now int64) []channel.Key {
	if c.Quota.CredentialSource == "DEDICATED" {
		return nil
	}
	keys := make([]channel.Key, 0, len(c.Keys))
	for _, key := range c.Keys {
		if key.CredentialSet && (keyID == "" && key.Routable(now) || keyID == key.ID) {
			keys = append(keys, key)
		}
	}
	slices.SortFunc(keys, func(a, b channel.Key) int {
		return cmp.Or(cmp.Compare(a.Name, b.Name), cmp.Compare(a.ID, b.ID))
	})
	return keys[:min(len(keys), 2)]
}

func quotaSnapshot(c channel.Channel, keyID string) fields {
	out := fields{"channelId": c.ID, "providerId": c.Quota.ProviderID, "scope": "CHANNEL", "cached": false,
		"sharedKeyCount": len(c.Keys), "attemptedKeys": []fields{}, "checkedAt": time.Now().UnixMilli()}
	if keyID != "" {
		out["scope"], out["targetKeyId"] = "KEY", keyID
	}
	return out
}

func (s *Server) queryQuotaProvider(ctx context.Context, c channel.Channel, keys []channel.Key, out fields) {
	q := c.Quota
	query := queryQuota
	switch q.ProviderID {
	case "":
		message := "此渠道未启用额度查询"
		if out["scope"] == "KEY" {
			message = "此密钥未启用额度查询，请先单独配置其所属账户"
		}
		maps.Copy(out, quotaFailure("DISABLED", message))
		return
	case "new-api", "sub2api":
	default:
		plugin, ok := s.quotaPlugins.Find(q.ProviderID)
		if !ok {
			maps.Copy(out, quotaFailure("UNSUPPORTED", "额度插件未安装或加载失败，请检查插件目录并重启网关"))
			return
		}
		query = func(ctx context.Context, c channel.Channel, secret string) fields {
			return s.queryQuotaPlugin(ctx, plugin, c, secret)
		}
	}
	if q.CredentialSource == "DEDICATED" {
		if q.Ciphertext == "" {
			maps.Copy(out, quotaFailure("ERROR", "尚未设置独立额度查询凭据，请先保存系统访问令牌"))
			return
		}
		secret, err := s.vault.Open(q.Ciphertext, q.Nonce, "")
		if err != nil || secret == "" {
			maps.Copy(out, quotaFailure("ERROR", "额度插件查询失败，请检查上游接口和插件配置"))
			return
		}
		out["credentialSource"] = "DEDICATED"
		maps.Copy(out, query(ctx, c, secret))
		return
	}
	if len(keys) == 0 {
		maps.Copy(out, quotaFailure("ERROR", "没有可用于额度查询的启用密钥"))
		return
	}
	refs := make([]fields, 0, len(keys))
	secrets := make([]string, 0, len(keys))
	result := quotaFailure("ERROR", "密钥凭据暂不可用，无法查询额度")
	for _, k := range keys {
		if ctx.Err() != nil {
			break
		}
		secret, err := s.credential(k)
		if err != nil || secret == "" {
			continue
		}
		secrets = append(secrets, secret)
		name := quotaText(k.Name, 120, secrets)
		if name == "" {
			name = "未命名密钥"
		}
		ref := fields{"id": k.ID, "name": name}
		refs = append(refs, ref)
		out["queryKey"], out["attemptedKeys"], out["credentialSource"] = ref, refs, "CHANNEL_KEY"
		result = query(ctx, c, secret)
		if result["status"] != "AUTHENTICATION_FAILED" {
			break
		}
	}
	for field, limit := range map[string]int{"message": 300, "unit": 40, "planName": 120} {
		if value, ok := result[field].(string); ok {
			result[field] = quotaText(value, limit, secrets)
		}
	}
	maps.Copy(out, result)
}
