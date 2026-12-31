// Package keypolicy manages automatic credential disabling and recovery probes.
package keypolicy

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/metrics"
)

type fields = map[string]any

type Service struct {
	db      *sql.DB
	metrics *metrics.Registry
	journal *outcomeJournal
}

func New(db *sql.DB, vault *credential.Vault) (*Service, error) {
	if vault == nil {
		return nil, errors.New("key outcome journal requires a vault")
	}
	journal := newOutcomeJournal(vault)
	journal.refresh()
	journal.signal()
	return &Service{db: db, journal: journal}, nil
}

func (s *Service) SetMetrics(m *metrics.Registry) { s.metrics = m }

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

type policyQuerier interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (s *Service) Global(ctx context.Context) (fields, error) { return globalPolicy(ctx, s.db) }

func globalPolicy(ctx context.Context, q policyQuerier) (fields, error) {
	return loadGlobalPolicy(ctx, q, false)
}

func loadGlobalPolicy(ctx context.Context, q policyQuerier, lock bool) (fields, error) {
	query := `select enabled,revision,updated_at,rules from key_auto_disable_settings where id=1`
	if lock {
		query += ` for update`
	}
	for {
		var enabled bool
		var updated, revision int64
		var raw *string
		err := q.QueryRowContext(ctx, query).Scan(&enabled, &revision, &updated, &raw)
		if err != nil {
			return nil, err
		}
		var rules []any
		if raw != nil {
			if err := json.Unmarshal([]byte(*raw), &rules); err != nil {
				rules = nil
			}
		}
		rules = rules[:min(len(rules), 50)]
		conditions, err := ruleConditions(rules)
		valid := err == nil && len(rules) > 0 && fillRuleDefaults(rules) && channel.ValidPolicy(fields{"enabled": enabled, "rules": rules})
		legacy := valid && isLegacyDefaultPolicy(conditions)
		if !valid || legacy {
			rules = defaultKeyPolicyRules()
			fillRuleDefaults(rules)
			conditions, err = ruleConditions(rules)
			if err != nil {
				return nil, err
			}
		}
		if legacy {
			data, err := json.Marshal(rules)
			if err != nil {
				return nil, err
			}
			err = q.QueryRowContext(ctx, `update key_auto_disable_settings set rules=$1,revision=revision+1,updated_at=$2
				where id=1 and revision=$3 and rules=$4 returning revision,updated_at`, string(data), time.Now().UnixMilli(), revision, raw).Scan(&revision, &updated)
			if errors.Is(err, sql.ErrNoRows) {
				continue
			}
			if err != nil {
				return nil, err
			}
		}
		auth, failures, window := legacyThresholds(conditions, true)
		return fields{"enabled": enabled, "rules": rules, "revision": revision, "updatedAt": updated, "authFailureThreshold": auth, "failureThreshold": failures, "failureWindowMinutes": window}, nil
	}
}

// The V57 built-in list predates the billing rule and used word boundaries.
// Match normalized rules so customized copies retain their content and order.
func isLegacyDefaultPolicy(rules []ruleCondition) bool {
	if len(rules) != 4 {
		return false
	}
	legacy := defaultKeyPolicyRules()[1:]
	legacy[1].(fields)["bodyPatterns"] = []string{`account[^\n]{0,40}(disabled|suspended|deactivated)`, `\bbilling\b`, `\bpayment\b`}
	defaults, err := ruleConditions(legacy)
	return err == nil && reflect.DeepEqual(rules, defaults)
}

func ruleConditions(rules []any) ([]ruleCondition, error) {
	data, err := json.Marshal(rules)
	if err != nil {
		return nil, err
	}
	var conditions []ruleCondition
	err = json.Unmarshal(data, &conditions)
	return conditions, err
}

func legacyThresholds(rules []ruleCondition, preferTransport bool) (auth, failures, window int) {
	auth, failures, window = 3, 5, 5
	if index := slices.IndexFunc(rules, func(r ruleCondition) bool {
		return r.ID != "insufficient_balance" && r.Streak && slices.Contains(r.StatusCodes, 401)
	}); index >= 0 {
		auth = rules[index].Threshold
	}
	index := -1
	if preferTransport {
		index = slices.IndexFunc(rules, func(r ruleCondition) bool { return r.IncludeTransportFailures })
	}
	if index < 0 {
		index = slices.IndexFunc(rules, func(r ruleCondition) bool { return !r.Streak })
	}
	if index >= 0 {
		failures, window = rules[index].Threshold, rules[index].WindowMinutes
	}
	return auth, failures, window
}

type settingsRequest struct {
	Enabled                                                      *bool
	Rules                                                        []any
	AuthFailureThreshold, FailureThreshold, FailureWindowMinutes *int
}

func (req settingsRequest) rules() []any {
	if req.Rules != nil {
		return req.Rules
	}
	if req.AuthFailureThreshold == nil || req.FailureThreshold == nil || req.FailureWindowMinutes == nil {
		return nil
	}
	auth, failures, window := *req.AuthFailureThreshold, *req.FailureThreshold, *req.FailureWindowMinutes
	if auth < 1 || auth > 100 || failures < 1 || failures > 1000 || window < 1 || window > 1440 {
		return nil
	}
	return []any{
		fields{"id": "legacy_auth_streak", "name": "连续鉴权失败", "statusCodes": []int{401, 403}, "threshold": auth, "windowMinutes": 1440, "action": "PERMANENT"},
		fields{"id": "legacy_failure_window", "name": "时间窗口内多次失败", "statusCodes": []int{401, 403, 429}, "statusCodeAtLeast": 500,
			"includeTransportFailures": true, "threshold": failures, "windowMinutes": window, "streak": false, "action": "PERMANENT"},
	}
}

func (s *Service) settings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		var req settingsRequest
		if !httpapi.Decode(w, r, &req) {
			return
		}
		rules := req.rules()
		conditions, err := ruleConditions(rules)
		if req.Enabled == nil || rules == nil || len(rules) > 50 || !fillRuleDefaults(rules) || !channel.ValidPolicy(fields{"enabled": req.Enabled, "rules": rules}) || err != nil {
			httpapi.Fail(w, 400, "invalid_key_auto_disable_settings", "密钥自动禁用策略无效")
			return
		}
		admin.Audit(r, "key_auto_disable_settings.update", "", "", nil)
		p, changed, err := s.saveSettings(w, r, *req.Enabled, rules, conditions)
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		if changed {
			admin.AuditCommitted(r)
		} else {
			admin.SkipAudit(r)
		}
		httpapi.JSON(w, 200, p)
		return
	}
	p, err := s.Global(r.Context())
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, 200, p)
}

func (s *Service) saveSettings(w http.ResponseWriter, r *http.Request, enabled bool, rules []any, conditions []ruleCondition) (fields, bool, error) {
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	p, err := loadGlobalPolicy(ctx, tx, true)
	if err != nil {
		return nil, false, err
	}
	currentRules, err := ruleConditions(p["rules"].([]any))
	if err != nil {
		return nil, false, err
	}
	changed := enabled != p["enabled"].(bool) || !reflect.DeepEqual(conditions, currentRules)
	if changed {
		before := settingsAuditSnapshot(p, currentRules)
		raw, err := json.Marshal(rules)
		if err != nil {
			return nil, false, err
		}
		auth, failures, window := legacyThresholds(conditions, false)
		_, err = tx.ExecContext(ctx, `update key_auto_disable_settings set enabled=$1,rules=$2,revision=revision+1,updated_at=$3,
			auth_failure_threshold=$4,failure_threshold=$5,failure_window_minutes=$6 where id=1`, enabled, string(raw), time.Now().UnixMilli(), min(auth, 100), failures, window)
		if err != nil {
			return nil, false, err
		}
		p, err = globalPolicy(ctx, tx)
		if err != nil {
			return nil, false, err
		}
		afterRules, err := ruleConditions(p["rules"].([]any))
		if err != nil {
			return nil, false, err
		}
		details := fields{"before": before, "after": settingsAuditSnapshot(p, afterRules)}
		if err := admin.WriteSuccessAudit(tx, w, r, details); err != nil {
			return nil, false, err
		}
	}
	return p, changed, tx.Commit()
}

func settingsAuditSnapshot(p fields, rules []ruleCondition) fields {
	encoded := make([]fields, 0, len(rules))
	for _, rule := range rules {
		// Match the stored Kotlin rule format, which omits default values.
		item := fields{"id": rule.ID, "name": rule.Name, "action": rule.Action}
		if len(rule.StatusCodes) > 0 {
			item["statusCodes"] = rule.StatusCodes
		}
		if rule.StatusCodeAtLeast != nil {
			item["statusCodeAtLeast"] = rule.StatusCodeAtLeast
		}
		if len(rule.BodyPatterns) > 0 {
			item["bodyPatterns"] = rule.BodyPatterns
		}
		if rule.MatchLogic != "AND" {
			item["matchLogic"] = rule.MatchLogic
		}
		if rule.RequestAction != "DEFAULT" {
			item["requestAction"] = rule.RequestAction
		}
		if rule.Threshold != 1 {
			item["threshold"] = rule.Threshold
		}
		if rule.WindowMinutes != 5 {
			item["windowMinutes"] = rule.WindowMinutes
		}
		if !rule.Streak {
			item["streak"] = false
		}
		if rule.DisableMinutes != nil {
			item["disableMinutes"] = rule.DisableMinutes
		}
		if rule.IncludeTransportFailures {
			item["includeTransportFailures"] = true
		}
		encoded = append(encoded, item)
	}
	return fields{"enabled": p["enabled"], "rules": encoded, "updatedAt": p["updatedAt"]}
}
