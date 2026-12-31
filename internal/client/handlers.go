package client

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

func (s *Service) list(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.QueryContext(r.Context(), keySelect+"ORDER BY created_at DESC,id")
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer rows.Close()
	clients := []*Key{}
	for rows.Next() {
		c, err := scanKey(rows)
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		clients = append(clients, c)
	}
	if err := rows.Err(); err != nil {
		httpapi.DBError(w, err)
		return
	}
	if err := s.loadUsage(r.Context(), clients, true); err != nil {
		httpapi.DBError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, 200, clients)
}

func generateKey() string {
	var b [32]byte
	rand.Read(b[:])
	return "sk-gw-" + base64.RawURLEncoding.EncodeToString(b[:])
}

func (s *Service) save(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	edit := id == "" || r.Method == http.MethodPut
	var raw json.RawMessage
	if edit && !httpapi.Decode(w, r, &raw) {
		return
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer tx.Rollback()
	var key string
	var c *Key
	status := 200
	if id == "" {
		id, key, status = store.NewID(), generateKey(), 201
		_, err = tx.ExecContext(ctx, `INSERT INTO client_keys(id,name,key_hash,key_prefix,created_at) VALUES($1,'',$2,$3,$4)`, id, credential.Hash(key), key[:12], time.Now().UnixMilli())
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
	}
	var lockedID string
	err = tx.QueryRowContext(ctx, "SELECT id FROM client_keys WHERE id=$1 FOR UPDATE", id).Scan(&lockedID)
	if errors.Is(err, sql.ErrNoRows) {
		httpapi.Fail(w, 404, "client_key_not_found", "调用方密钥不存在")
		return
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	c, err = scanKey(tx.QueryRowContext(ctx, keySelect+"WHERE id=$1", id))
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	switch {
	case r.Method == http.MethodDelete:
		_, err = tx.ExecContext(ctx, "DELETE FROM client_keys WHERE id=$1", id)
		status = 204
	case r.Pattern == "POST /admin/api/client-keys/{id}/revoke":
		_, err = tx.ExecContext(ctx, "UPDATE client_keys SET enabled=false,revoked_at=coalesce(revoked_at,$1) WHERE id=$2", time.Now().UnixMilli(), id)
	case c.RevokedAt != nil:
		httpapi.Fail(w, 409, "client_key_revoked", "调用方密钥已撤销，不能修改或轮换")
		return
	case edit:
		if !editKey(w, ctx, tx, c, raw, status == 201) {
			return
		}
	default:
		key = generateKey()
		_, err = tx.ExecContext(ctx, "UPDATE client_keys SET key_hash=$1,key_prefix=$2,rotated_at=$3 WHERE id=$4", credential.Hash(key), key[:12], time.Now().UnixMilli(), id)
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	if status != 204 {
		c, err = scanKey(tx.QueryRowContext(ctx, keySelect+"WHERE id=$1", id))
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
	}
	if err := tx.Commit(); err != nil {
		httpapi.DBError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if status == 204 {
		w.WriteHeader(status)
		return
	}
	if key != "" {
		httpapi.JSON(w, status, struct {
			*Key
			Secret string `json:"key"`
		}{c, key})
		return
	}
	if err := s.loadUsage(ctx, []*Key{c}, false); err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, status, c)
}

// Only editable fields are decoded. Absent limits retain their previous values,
// while JSON null clears an individual limit. Scope changes replace all modes.
func editKey(w http.ResponseWriter, ctx context.Context, tx *sql.Tx, c *Key, raw json.RawMessage, create bool) bool {
	var req struct {
		Name          string
		Enabled       *bool
		ExpiresAt     json.RawMessage
		ConfigVersion *int64
		AccessPolicy  *struct {
			accessPolicy
			StrictPassthrough *bool `json:"strictPassthrough"`
		}
		IPPolicy *ipPolicy
	}
	limits := c.Limits
	if json.Unmarshal(raw, &req) != nil || json.Unmarshal(raw, &limits) != nil || !httpapi.ValidName(req.Name) {
		httpapi.Fail(w, 400, "invalid_client_key", "密钥名称或参数无效")
		return false
	}
	if req.ConfigVersion != nil && *req.ConfigVersion != c.ConfigVersion {
		httpapi.Fail(w, 409, "client_key_update_conflict", "调用方密钥配置已变化，请刷新后重试")
		return false
	}
	if req.Enabled != nil {
		c.Enabled = *req.Enabled
	}
	if req.ExpiresAt != nil && (json.Unmarshal(req.ExpiresAt, &c.ExpiresAt) != nil || c.ExpiresAt != nil && *c.ExpiresAt <= time.Now().UnixMilli()) {
		httpapi.Fail(w, 400, "invalid_client_key", "过期时间必须晚于当前时间")
		return false
	}
	if err := limits.Validate(false); err != nil {
		httpapi.Fail(w, 400, "invalid_client_key", err.Error())
		return false
	}
	if req.IPPolicy != nil {
		c.IPPolicy = *req.IPPolicy
		for _, rules := range []*[]string{&c.IPPolicy.Allowlist, &c.IPPolicy.Denylist} {
			*rules = append([]string{}, (*rules)...)
			for i, raw := range *rules {
				rule := strings.TrimSpace(raw)
				if _, err := networkPrefix(rule); err != nil || len(rule) > 64 || len(*rules) > 256 {
					httpapi.Fail(w, 400, "invalid_client_key_ip_policy", "IP 规则必须为合法的 IP 地址或 CIDR，每份名单最多 256 条")
					return false
				}
				(*rules)[i] = rule
			}
		}
	}
	if req.AccessPolicy != nil {
		if !replaceAccess(w, ctx, tx, c, req.AccessPolicy.accessPolicy) {
			return false
		}
	}
	if req.AccessPolicy != nil && req.AccessPolicy.StrictPassthrough != nil {
		c.AccessPolicy.StrictPassthrough = *req.AccessPolicy.StrictPassthrough
	}
	if !create {
		c.ConfigVersion++
	}
	allow, _ := json.Marshal(c.IPPolicy.Allowlist)
	deny, _ := json.Marshal(c.IPPolicy.Denylist)
	_, err := tx.ExecContext(ctx, `UPDATE client_keys SET name=$2,enabled=$3,expires_at=$4,daily_request_limit=$5,daily_token_limit=$6,
        daily_usd_limit=$7,requests_per_minute=$8,max_concurrent_requests=$9,daily_reset_timezone=$10,daily_reset_time=$11,
        quota_reset_revision=$12,config_version=$13,ip_allowlist=$14,ip_denylist=$15,strict_passthrough=$16 WHERE id=$1`,
		c.ID, req.Name, c.Enabled, c.ExpiresAt, limits.DailyRequestLimit, limits.DailyTokenLimit, limits.DailyUSDLimit, limits.RequestsPerMinute,
		limits.MaxConcurrentRequests, limits.DailyResetTimezone, limits.DailyResetTime, limits.NextRevision(c.Limits), c.ConfigVersion, string(allow), string(deny), c.AccessPolicy.StrictPassthrough)
	if err != nil {
		httpapi.DBError(w, err)
		return false
	}
	return true
}
