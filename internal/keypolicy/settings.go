// Package keypolicy manages automatic credential disabling and recovery probes.
package keypolicy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

type fields = map[string]any

type Service struct {
	db *sql.DB
}

func New(db *sql.DB) *Service {
	return &Service{db: db}
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/api/key-auto-disable-settings", s.settings)
	mux.HandleFunc("PUT /admin/api/key-auto-disable-settings", s.settings)
}

// Empty rules in an older database select the built-in ordered policy.
func defaultKeyPolicyRules() []any {
	return []any{
		fields{"id": "insufficient_balance", "name": "账户余额或计费异常", "statusCodes": []int{401, 402, 403}, "threshold": 1, "action": "PERMANENT", "bodyPatterns": []string{
			`(?:^|[^\w-])INSUFFICIENT_BALANCE(?:$|[^\w-])`, `(?:^|[^\w-])billing[\s_-]*error(?:$|[^\w-])`, `(?:^|[^\w-])insufficient[\s_-]*(balance|credit|funds)(?:$|[^\w-])`,
			`(?:^|[^\w-])payment[\s_-]*required(?:$|[^\w-])`, "余额不足", "欠费", "请充值", "额度(不足|用尽)"}},
		fields{"id": "credential_invalid", "name": "凭据失效", "statusCodes": []int{401, 403}, "threshold": 2, "action": "PERMANENT", "bodyPatterns": []string{
			`invalid[\s_-]*(x-)?api[\s_-]?key`, "incorrect api key", "authentication_error", "invalid_grant"}},
		fields{"id": "account_blocked", "name": "上游账号被停", "statusCodes": []int{401, 403}, "threshold": 1, "action": "PERMANENT", "bodyPatterns": []string{
			`account[^\n]{0,40}(disabled|suspended|deactivated)`, `(?:^|[^\w-])billing(?:$|[^\w-])`, `(?:^|[^\w-])payment(?:$|[^\w-])`}},
		fields{"id": "auth_rejected", "name": "鉴权被拒", "statusCodes": []int{401, 403}, "threshold": 3, "action": "TEMPORARY", "disableMinutes": 30, "streak": false},
		fields{"id": "upstream_unstable", "name": "上游不稳定", "statusCodes": []int{429}, "statusCodeAtLeast": 500, "includeTransportFailures": true, "threshold": 8, "action": "TEMPORARY", "disableMinutes": 10, "streak": false},
	}
}

func fillRuleDefaults(rules []any) bool {
	defaults := fields{"statusCodes": []int{}, "statusCodeAtLeast": nil, "bodyPatterns": []string{}, "windowMinutes": 5, "threshold": 1, "streak": true, "disableMinutes": nil, "matchLogic": "AND", "requestAction": "DEFAULT", "includeTransportFailures": false}
	for _, val := range rules {
		rule, ok := val.(fields)
		if !ok || rule == nil {
			return false
		}
		for name, value := range defaults {
			if _, ok := rule[name]; !ok {
				rule[name] = value
			}
		}
		if rule["matchLogic"] != "AND" && rule["matchLogic"] != "OR" {
			return false
		}
		if rule["requestAction"] != "FAILOVER" && rule["requestAction"] != "FAIL_FAST" && rule["requestAction"] != "DEFAULT" {
			return false
		}
	}
	return true
}

func (s *Service) Global(ctx context.Context) (fields, error) {
	var enabled bool
	var authThreshold, threshold, window int
	var updated, revision int64
	var raw *string
	err := s.db.QueryRowContext(ctx, `select enabled,auth_failure_threshold,failure_threshold,failure_window_minutes,revision,updated_at,rules from key_auto_disable_settings where id=1`).Scan(&enabled, &authThreshold, &threshold, &window, &revision, &updated, &raw)
	if err != nil {
		return nil, err
	}
	var rules []any
	if raw != nil {
		if err = json.Unmarshal([]byte(*raw), &rules); err != nil {
			return nil, err
		}
	}
	if len(rules) == 0 {
		rules = defaultKeyPolicyRules()
	}
	if !fillRuleDefaults(rules) {
		return nil, errors.New("invalid key disable rules")
	}
	return fields{"enabled": enabled, "rules": rules, "revision": revision, "updatedAt": updated, "authFailureThreshold": authThreshold, "failureThreshold": threshold, "failureWindowMinutes": window}, nil
}

func (s *Service) settings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		var req fields
		if !httpapi.Decode(w, r, &req) {
			return
		}
		rules, ok := req["rules"].([]any)
		if !ok || len(rules) > 50 || !fillRuleDefaults(rules) || !channel.ValidPolicy(req) {
			httpapi.Fail(w, 400, "invalid_key_auto_disable_settings", "密钥自动禁用策略无效")
			return
		}
		raw, _ := json.Marshal(rules)
		_, err := s.db.ExecContext(r.Context(), `update key_auto_disable_settings set enabled=$1,rules=$2,revision=revision+1,updated_at=$3 where id=1`, req["enabled"], string(raw), time.Now().UnixMilli())
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		admin.Audit(r, "key_auto_disable_settings.update", "", "", fields{"enabled": req["enabled"], "ruleCount": len(rules)})
	}
	p, err := s.Global(r.Context())
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, 200, p)
}
