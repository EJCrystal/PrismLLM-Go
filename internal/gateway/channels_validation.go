package gateway

import (
	"encoding/json"
	"net/http"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

func (s *Server) channelPolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := channel.Load(ctx, s.db, r.PathValue("id"))
	if httpapi.ChannelReadError(w, err) {
		return
	}
	global, err := s.keyPolicy.Global(ctx)
	if httpapi.ChannelReadError(w, err) {
		return
	}
	var override map[string]any
	if r.Method == http.MethodPut {
		var req struct{ Override map[string]any }
		if !httpapi.Decode(w, r, &req) {
			return
		}
		override = req.Override
		var raw *string
		if override != nil {
			if !channel.ValidPolicy(override) {
				httpapi.Fail(w, 400, "invalid_key_disable_policy", "渠道自动禁用规则无效")
				return
			}
			data, _ := json.Marshal(override)
			value := string(data)
			raw = &value
		}
		result, err := s.db.ExecContext(ctx, `UPDATE channels SET key_disable_policy=$2,key_disable_policy_revision=key_disable_policy_revision+1
            WHERE id=$1 AND key_disable_policy_revision=$3`, c.ID, raw, c.KeyDisablePolicyRevision)
		if httpapi.ChannelReadError(w, err) {
			return
		}
		if n, _ := result.RowsAffected(); n != 1 {
			httpapi.Fail(w, 409, "channel_policy_changed", "渠道策略已变更，请刷新后重试")
			return
		}
	} else if len(c.KeyDisablePolicy) > 0 {
		if httpapi.ChannelReadError(w, json.Unmarshal(c.KeyDisablePolicy, &override)) {
			return
		}
	}
	mode := "inherit"
	effective := global
	if override != nil {
		mode = "disabled"
		effective = override
		if override["enabled"] == true {
			mode = "custom"
			if global["enabled"] == true {
				own, _ := override["rules"].([]any)
				fallback, _ := global["rules"].([]any)
				effective = map[string]any{"enabled": true, "rules": append(own, fallback...)}
			}
		}
	}
	httpapi.JSON(w, 200, map[string]any{"channelId": c.ID, "mode": mode, "override": override, "globalPolicy": global, "effective": effective})
}
