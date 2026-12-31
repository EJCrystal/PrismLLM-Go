package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"maps"
	"net/http"
	"regexp"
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

func quotaProviders(w http.ResponseWriter, r *http.Request) {
	httpapi.JSON(w, 200, []fields{
		{"id": "new-api", "displayName": "New API", "apiVersion": 1},
		{"id": "sub2api", "displayName": "Sub2API", "apiVersion": 1},
	})
}

var quotaProviderID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

func (s *Server) writeQuota(ctx context.Context, tx *sql.Tx, channelID, keyID string, old *channel.Quota, input quotaRequest) error {
	settings := input.Quota
	settings.ApplyDefaults()
	config, err := json.Marshal(settings.Config)
	if err != nil {
		return err
	}
	secret := strings.TrimSpace(input.Credential)
	if settings.ProviderID != "" && !quotaProviderID.MatchString(settings.ProviderID) || len(config) > 8192 ||
		settings.CredentialSource != "CHANNEL_KEY" && settings.CredentialSource != "DEDICATED" ||
		utf8.RuneCountInString(secret) > 4096 || strings.IndexFunc(secret, unicode.IsControl) >= 0 || input.ClearCredential && secret != "" {
		return channel.Issue{Status: 400, Code: "invalid_quota_settings", Message: "额度插件配置或凭据无效"}
	}
	var ciphertext, nonce string
	if secret != "" {
		ciphertext, nonce, err = s.vault.Seal(secret, "")
		if err != nil {
			return err
		}
	} else if !input.ClearCredential && old != nil {
		ciphertext, nonce = old.Ciphertext, old.Nonce
	}
	raw, err := json.Marshal(fields{"providerId": settings.ProviderID, "config": settings.Config, "credentialSource": settings.CredentialSource})
	if err != nil {
		return err
	}
	if keyID == "" {
		_, err = tx.ExecContext(ctx, `UPDATE channels SET quota_settings=$2,quota_credential_ciphertext=$3,quota_credential_nonce=$4,updated_at=$5 WHERE id=$1`,
			channelID, string(raw), ciphertext, nonce, time.Now().UnixMilli())
		return err
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO channel_key_quota_settings(key_id,settings,credential_ciphertext,credential_nonce,updated_at)
        VALUES($1,$2,$3,$4,$5) ON CONFLICT(key_id) DO UPDATE SET settings=excluded.settings,credential_ciphertext=excluded.credential_ciphertext,
        credential_nonce=excluded.credential_nonce,updated_at=excluded.updated_at`, keyID, string(raw), ciphertext, nonce, time.Now().UnixMilli())
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE channels SET updated_at=$2 WHERE id=$1", channelID, time.Now().UnixMilli())
	return err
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
	if channel.WriteError(w, s.writeQuota(ctx, tx, c.ID, keyID, old, input)) || channel.WriteError(w, tx.Commit()) {
		return
	}
	admin.Audit(r, "channel.quota.update", "channel", c.ID, fields{"keyId": keyID, "providerId": input.ProviderID})
	s.respondChannel(w, r, c.ID, 200)
}

type cachedQuota struct {
	at     time.Time
	result fields
}

type channelQuotaCache struct {
	sync.Mutex
	inFlight singleflight.Group
	entries  map[string]cachedQuota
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
	signature, _ := json.Marshal([]any{c.ID, keyID, c.BaseURL, c.Quota, c.Quota.Ciphertext, c.Keys})
	cacheKey := credential.Hash(string(signature))
	cache := &s.channelQuotas
	response, err, _ := cache.inFlight.Do(cacheKey, func() (any, error) {
		cache.Lock()
		if cached, ok := cache.entries[cacheKey]; ok && time.Since(cached.at) < time.Minute {
			cache.Unlock()
			copy := maps.Clone(cached.result)
			copy["cached"] = true
			return copy, nil
		}
		if cache.active >= 4 {
			cache.Unlock()
			return nil, channel.Issue{Status: 429, Code: "quota_busy", Message: "额度查询繁忙，请稍后重试"}
		}
		cache.active++
		cache.Unlock()
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		defer cancel()
		result := s.queryQuotaProvider(ctx, c, keyID)
		cache.Lock()
		defer cache.Unlock()
		cache.active--
		if ctx.Err() == nil {
			if cache.entries == nil || len(cache.entries) >= 1024 {
				cache.entries = make(map[string]cachedQuota)
			}
			cache.entries[cacheKey] = cachedQuota{time.Now(), result}
		}
		return result, nil
	})
	if channel.WriteError(w, err) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, 200, response)
}

func (s *Server) queryQuotaProvider(ctx context.Context, c channel.Channel, keyID string) fields {
	q := c.Quota
	refs := []fields{}
	out := fields{"channelId": c.ID, "providerId": q.ProviderID, "scope": "CHANNEL", "cached": false, "sharedKeyCount": len(c.Keys), "attemptedKeys": refs, "checkedAt": time.Now().UnixMilli()}
	if keyID != "" {
		out["scope"], out["targetKeyId"] = "KEY", keyID
	}
	if q.ProviderID == "" {
		out["status"], out["message"] = "DISABLED", "未启用额度查询"
		return out
	}
	if q.ProviderID != "new-api" && q.ProviderID != "sub2api" {
		out["status"], out["message"] = "UNSUPPORTED", "没有安装该额度插件"
		return out
	}
	out["status"], out["message"] = "ERROR", "没有可用于查询的凭据"
	if q.CredentialSource == "DEDICATED" {
		if secret, err := s.vault.Open(q.Ciphertext, q.Nonce, ""); err == nil && secret != "" {
			out["credentialSource"] = "DEDICATED"
			delete(out, "message")
			maps.Copy(out, queryQuota(ctx, c, secret))
		}
		return out
	}
	for _, k := range c.Keys {
		if keyID == "" && !k.Routable(time.Now().UnixMilli()) {
			continue
		}
		secret, err := s.credential(k)
		if err != nil || secret == "" {
			continue
		}
		ref := fields{"id": k.ID, "name": strings.ReplaceAll(k.Name, secret, "[REDACTED]")}
		refs = append(refs, ref)
		out["queryKey"], out["attemptedKeys"], out["credentialSource"] = ref, refs, "CHANNEL_KEY"
		delete(out, "message")
		maps.Copy(out, queryQuota(ctx, c, secret))
		if out["status"] != "AUTHENTICATION_FAILED" || len(refs) == 2 {
			break
		}
	}
	return out
}
