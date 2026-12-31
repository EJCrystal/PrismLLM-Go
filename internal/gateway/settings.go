package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/robfig/cron/v3"
)

func (s *Server) registerSettings(m *http.ServeMux) {
	for path, handler := range map[string]http.HandlerFunc{
		"key-auto-disable-settings":    s.keyPolicySettings,
		"upstream-request-settings":    s.requestSettings,
		"model-test-settings":          s.testSettings,
		"upstream-model-sync-settings": s.syncSettings,
		"system-prompt-settings":       s.promptSettings,
		"web-search-settings":          s.searchSettings,
	} {
		m.HandleFunc("GET /admin/api/"+path, handler)
		m.HandleFunc("PUT /admin/api/"+path, handler)
	}
	m.HandleFunc("POST /admin/api/upstream-request-settings/header-catalog/refresh", s.requestSettings)
	m.HandleFunc("PUT /admin/api/upstream-request-settings/header-profiles/{profileId}/pin", s.requestSettings)
	m.HandleFunc("DELETE /admin/api/upstream-request-settings/header-profiles/{profileId}/pin", s.requestSettings)
}

func (s *Server) testSettings(w http.ResponseWriter, r *http.Request) {
	iqAvailable := envBool("IQ_TEST_ENABLED", true)
	fpAvailable := envBool("FINGERPRINT_ENABLED", true)
	if r.Method == http.MethodPut {
		var req struct {
			DefaultPrompt                         string
			IQTestEnabled, FingerprintTestEnabled *bool
		}
		if !decode(w, r, &req) {
			return
		}
		req.DefaultPrompt = strings.TrimSpace(req.DefaultPrompt)
		if req.DefaultPrompt == "" || utf8.RuneCountInString(req.DefaultPrompt) > 4000 {
			fail(w, 400, "invalid_model_test_settings", "默认提示词长度必须在 1..4000 之间")
			return
		}
		if !iqAvailable {
			req.IQTestEnabled = nil
		}
		if !fpAvailable {
			req.FingerprintTestEnabled = nil
		}
		_, err := s.db.ExecContext(r.Context(), `update model_test_settings set default_prompt=$1,default_reasoning_effort=NULL,
   iq_test_enabled=coalesce($2, iq_test_enabled),fingerprint_test_enabled=coalesce($3, fingerprint_test_enabled),updated_at=$4 where id=1`,
			req.DefaultPrompt, req.IQTestEnabled, req.FingerprintTestEnabled, nowMS())
		if err != nil {
			dbError(w, err)
			return
		}
		s.audit(r, "model_test_settings.update", "", "", nil)
	}
	var prompt string
	var iq, fp bool
	var updated int64
	err := s.db.QueryRowContext(r.Context(), `select default_prompt,iq_test_enabled,fingerprint_test_enabled,updated_at from model_test_settings where id=1`).Scan(&prompt, &iq, &fp, &updated)
	if err != nil {
		dbError(w, err)
		return
	}
	writeJSON(w, 200, fields{"defaultPrompt": prompt, "defaultReasoningEffort": nil, "iqTestEnabled": iq && iqAvailable, "fingerprintTestEnabled": fp && fpAvailable,
		"iqTestAvailable": iqAvailable, "fingerprintTestAvailable": fpAvailable, "updatedAt": updated})
}

func (s *Server) syncSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		var req struct{ CronExpression string }
		if !decode(w, r, &req) {
			return
		}
		expr := strings.TrimSpace(req.CronExpression)
		schedule, err := cron.ParseStandard(expr)
		if len(expr) > 100 || len(strings.Fields(expr)) != 5 || err != nil || schedule.Next(time.Now()).IsZero() {
			fail(w, 400, "invalid_model_sync_cron", "请填写有可执行时间的五段 cron 表达式")
			return
		}
		_, err = s.db.ExecContext(r.Context(), "update upstream_model_sync_settings set cron_expression=$1,updated_at=$2 where id=1", expr, nowMS())
		if err != nil {
			dbError(w, err)
			return
		}
		s.audit(r, "upstream_model_sync_settings.update", "", "", nil)
	}
	var expr string
	var updated int64
	err := s.db.QueryRowContext(r.Context(), "select cron_expression,updated_at from upstream_model_sync_settings where id=1").Scan(&expr, &updated)
	if err != nil {
		dbError(w, err)
		return
	}
	zone := time.Local.String()
	if zone == "Local" {
		zone, _ = time.Now().Zone()
	}
	writeJSON(w, 200, fields{"cronExpression": expr, "timeZone": zone, "updatedAt": updated})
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

func (s *Server) globalKeyPolicy(ctx context.Context) (fields, error) {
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

func (s *Server) keyPolicySettings(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPut {
		var req fields
		if !decode(w, r, &req) {
			return
		}
		rules, ok := req["rules"].([]any)
		if !ok || len(rules) > 50 || !fillRuleDefaults(rules) || !validChannelPolicy(req) {
			fail(w, 400, "invalid_key_auto_disable_settings", "密钥自动禁用策略无效")
			return
		}
		raw, _ := json.Marshal(rules)
		_, err := s.db.ExecContext(r.Context(), `update key_auto_disable_settings set enabled=$1,rules=$2,revision=revision+1,updated_at=$3 where id=1`, req["enabled"], string(raw), nowMS())
		if err != nil {
			dbError(w, err)
			return
		}
		s.audit(r, "key_auto_disable_settings.update", "", "", fields{"enabled": req["enabled"], "ruleCount": len(rules)})
	}
	p, err := s.globalKeyPolicy(r.Context())
	if err != nil {
		dbError(w, err)
		return
	}
	writeJSON(w, 200, p)
}

type searchConfig struct {
	Enabled                                        bool
	Provider, APIKey, BaseURL                      string
	MaxResults, TimeoutMs, MaxRounds, MaxPageChars int
	source, keySource, urlSource                   string
	unreadable                                     bool
	updated                                        int64
}

func (c *searchConfig) resolveDefaults() {
	c.keySource, c.urlSource = "settings", "settings"
	provider := strings.ToLower(env("WEB_SEARCH_PROVIDER", "tavily"))
	if c.APIKey == "" {
		c.keySource = "none"
		if provider == c.Provider && env("WEB_SEARCH_API_KEY", "") != "" {
			c.keySource = "environment"
			c.APIKey = strings.TrimSpace(env("WEB_SEARCH_API_KEY", ""))
		}
	}
	if c.BaseURL == "" {
		c.urlSource = "none"
		if provider == c.Provider && env("WEB_SEARCH_BASE_URL", "") != "" {
			c.urlSource = "environment"
			c.BaseURL = strings.TrimSpace(env("WEB_SEARCH_BASE_URL", ""))
		}
	}
}

func (s *Server) webSearchConfig(ctx context.Context) (searchConfig, error) {
	var c searchConfig
	var ciphertext, nonce string
	err := s.db.QueryRowContext(ctx, `select enabled,provider,api_key_ciphertext,api_key_nonce,coalesce(base_url,''),max_results,timeout_ms,max_rounds,max_page_chars,updated_at from web_search_settings where id=1`).Scan(
		&c.Enabled, &c.Provider, &ciphertext, &nonce, &c.BaseURL, &c.MaxResults, &c.TimeoutMs, &c.MaxRounds, &c.MaxPageChars, &c.updated)
	if errors.Is(err, sql.ErrNoRows) {
		c = searchConfig{Provider: strings.ToLower(env("WEB_SEARCH_PROVIDER", "tavily")), MaxResults: envInt("WEB_SEARCH_MAX_RESULTS", 6), TimeoutMs: envInt("WEB_SEARCH_TIMEOUT_MS", 15000), MaxRounds: envInt("WEB_SEARCH_MAX_ROUNDS", 6), MaxPageChars: envInt("WEB_SEARCH_MAX_PAGE_CHARS", 1500), source: "environment"}
		c.resolveDefaults()
		c.Enabled = envBool("WEB_SEARCH_ENABLED", c.APIKey != "" || c.Provider == "searxng" && c.BaseURL != "")
	} else if err != nil {
		return c, err
	} else {
		c.source = "settings"
		if ciphertext != "" {
			c.APIKey, err = s.open(ciphertext, nonce, "")
			c.unreadable = err != nil
		}
		c.resolveDefaults()
	}
	if !c.valid() {
		c.Enabled = false
	}
	return c, nil
}

func (c searchConfig) valid() bool {
	if !slices.Contains([]string{"tavily", "brave", "exa", "deepseek", "searxng"}, c.Provider) || c.MaxResults < 1 || c.MaxResults > 20 || c.TimeoutMs < 1000 || c.TimeoutMs > 120000 || c.MaxRounds < 1 || c.MaxRounds > 10 || c.MaxPageChars < 100 || c.MaxPageChars > 10000 {
		return false
	}
	if c.Enabled && (c.Provider == "searxng" && c.BaseURL == "" || c.Provider != "searxng" && c.APIKey == "") {
		return false
	}
	if c.BaseURL == "" {
		return true
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || len(c.BaseURL) > 500 || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && (!c.Enabled || c.Provider == "searxng" || slices.Contains([]string{"127.0.0.1", "::1", "localhost"}, strings.ToLower(u.Hostname())))
}

func (s *Server) searchSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	current, err := s.webSearchConfig(ctx)
	if err != nil {
		dbError(w, err)
		return
	}
	if r.Method == http.MethodPut {
		var req struct {
			searchConfig
			ClearAPIKey bool
		}
		req.MaxResults, req.TimeoutMs, req.MaxRounds, req.MaxPageChars = 6, 15000, 6, 1500
		if !decode(w, r, &req) {
			return
		}
		req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
		req.APIKey = strings.TrimSpace(req.APIKey)
		req.BaseURL = strings.TrimSpace(req.BaseURL)
		preserve := !req.ClearAPIKey && req.APIKey == "" && current.Provider == req.Provider
		if req.ClearAPIKey {
			req.APIKey = ""
		}
		resolved := req.searchConfig
		if preserve {
			resolved.APIKey = current.APIKey
		}
		resolved.resolveDefaults()
		if !resolved.valid() {
			fail(w, 400, "invalid_web_search_settings", "请检查搜索服务、密钥、地址和限额设置")
			return
		}
		var ciphertext, nonce string
		if req.APIKey != "" {
			ciphertext, nonce, err = s.seal(req.APIKey, "")
			if err != nil {
				dbError(w, err)
				return
			}
		}
		_, err = s.db.ExecContext(ctx, `insert into web_search_settings(id,enabled,provider,api_key_ciphertext,api_key_nonce,base_url,max_results,timeout_ms,max_rounds,max_page_chars,updated_at)
  values(1,$1,$2,$3,$4,nullif($5,''),$6,$7,$8,$9,$10) on conflict(id) do update set enabled=excluded.enabled,provider=excluded.provider,
  api_key_ciphertext=case when $11 and web_search_settings.provider=excluded.provider then web_search_settings.api_key_ciphertext else excluded.api_key_ciphertext end,
  api_key_nonce=case when $11 and web_search_settings.provider=excluded.provider then web_search_settings.api_key_nonce else excluded.api_key_nonce end,
  base_url=excluded.base_url,max_results=excluded.max_results,timeout_ms=excluded.timeout_ms,max_rounds=excluded.max_rounds,max_page_chars=excluded.max_page_chars,updated_at=excluded.updated_at`,
			req.Enabled, req.Provider, ciphertext, nonce, req.BaseURL, req.MaxResults, req.TimeoutMs, req.MaxRounds, req.MaxPageChars, nowMS(), preserve)
		if err != nil {
			dbError(w, err)
			return
		}
		s.audit(r, "web_search_settings.update", "", "", nil)
		current, err = s.webSearchConfig(ctx)
		if err != nil {
			dbError(w, err)
			return
		}
	}
	writeJSON(w, 200, fields{"enabled": current.Enabled, "provider": current.Provider, "apiKeySet": current.APIKey != "", "apiKeySource": current.keySource, "apiKeyUnreadable": current.unreadable,
		"baseUrl": logValue(current.BaseURL), "baseUrlSource": current.urlSource, "maxResults": current.MaxResults, "timeoutMs": current.TimeoutMs, "maxRounds": current.MaxRounds, "maxPageChars": current.MaxPageChars, "source": current.source, "updatedAt": current.updated})
}
