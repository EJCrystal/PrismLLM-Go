package client

import (
	"context"
	"database/sql"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

func validScope(mode string, n int) bool {
	return mode == "allowlist" || mode == "denylist" || mode == "unrestricted" && n == 0
}

func replaceAccess(w http.ResponseWriter, ctx context.Context, tx *sql.Tx, c *Key, p accessPolicy) bool {
	invalid := func(msg string) bool { httpapi.Fail(w, 400, "invalid_client_key_access_policy", msg); return false }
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
			httpapi.DBError(w, err)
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
		httpapi.DBError(w, err)
		return false
	}
	// Table names only come from these fixed enum values, never request data.
	for _, list := range []struct{ mode, prefix string }{{"allowlist", "client_key_allowed_"}, {"denylist", "client_key_denied_"}} {
		for _, dimension := range []string{"channels", "models", "channel_keys"} {
			if _, err := tx.ExecContext(ctx, "DELETE FROM "+list.prefix+dimension+" WHERE client_key_id=$1", c.ID); err != nil {
				httpapi.DBError(w, err)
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
			if store.SQLStateIs(err, "23503") || store.SQLStateIs(err, "22001") {
				return invalid("渠道或渠道凭据不存在，或不属于指定渠道")
			}
			httpapi.DBError(w, err)
			return false
		}
	}
	return true
}
