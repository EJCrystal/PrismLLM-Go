package gateway

import (
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
)

var overrideManagedHeaders = strings.Fields("authorization proxy-authorization x-api-key x-goog-api-key cookie set-cookie host content-length content-type content-encoding transfer-encoding connection te trailer accept-encoding upgrade expect traceparent")
var passthroughProtected = strings.Fields("keep-alive http2-settings origin referer via forwarded true-client-ip x-request-id x-correlation-id baggage b3 tracestate x-real-ip x-client-ip openai-organization openai-project chatgpt-account-id x-reasoning-included")
var passthroughPrefixes = strings.Fields("proxy- sec- cf- cloudfront- x-amz- x-amzn- x-envoy- x-prism- x-prismllm- x-forwarded- x-original- x-remote- x-b3- x-datadog- x-cloud-trace- x-goog-iap- x-ssl- x-tls- x-vercel- x-ms-client- x-apigateway-")
var passthroughSensitive = strings.Fields("key apikey auth authorization authuser authenticate authenticated bearer token secret password passwd credential credentials signature cookie jwt csrf xsrf session identity user account internal private principal cert trace traceparent tracestate baggage forwarded proxy ip email oauth sso")
var passthroughSuffixes = strings.Fields("apikey token secret password credential signature cookie sessionid")

func allowedExtraHeader(name string) bool {
	if !extraHeaderName.MatchString(name) {
		return false
	}
	name = strings.NewReplacer("_", "-", ".", "-").Replace(name)
	if slices.Contains(overrideManagedHeaders, name) || slices.Contains(passthroughProtected, name) {
		return false
	}
	for _, prefix := range passthroughPrefixes {
		if strings.HasPrefix(name, prefix) {
			return false
		}
	}
	for _, part := range strings.Split(name, "-") {
		if slices.Contains(passthroughSensitive, part) {
			return false
		}
		for _, suffix := range passthroughSuffixes {
			if strings.HasSuffix(part, suffix) {
				return false
			}
		}
	}
	return true
}

var overrideHeaderName = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,128}$")
var overrideReservedFields = strings.Fields("model stream messages input contents system systemInstruction system_instruction instructions tools")

func validateChannelOverrides(o map[string]any) error {
	data, err := json.Marshal(o)
	if err != nil || len(data) > 65536 {
		return errors.New("请求覆盖配置不能超过 64KB")
	}
	layers := []map[string]any{o}
	if o["protocols"] != nil {
		protocols, ok := o["protocols"].(map[string]any)
		if !ok {
			return errors.New("协议覆盖参数无效")
		}
		for p, v := range protocols {
			layer, ok := v.(map[string]any)
			if !knownProtocol(p) || !ok {
				return errors.New("协议覆盖参数无效")
			}
			layers = append(layers, layer)
		}
	}
	for _, layer := range layers {
		if v := layer["headerProfile"]; v != nil && v != "none" && v != "auto" && v != "codex" && v != "google" && v != "claude" {
			return errors.New("请求头预设无效")
		}
		if !overrideValueOK(layer["userAgent"]) {
			return errors.New("User-Agent 无效")
		}
		seen := map[string]bool{}
		headers, ok := layer["headers"].(map[string]any)
		if !ok && layer["headers"] != nil || len(headers) > 64 {
			return errors.New("请求头配置无效")
		}
		for n, v := range headers {
			name := strings.ToLower(n)
			if !overrideHeaderName.MatchString(name) || !overrideValueOK(v) || seen[name] || slices.Contains(overrideManagedHeaders, name) {
				return errors.New("请求头名称或值无效、重复或由网关管理")
			}
			seen[name] = true
		}
		for _, field := range []string{"body", "extraBody"} {
			if layer[field] == nil {
				continue
			}
			body, ok := layer[field].(map[string]any)
			if !ok || !validOverrideDepth(body, 0) {
				return errors.New("请求体覆盖必须为对象，嵌套不超过 32 层")
			}
			names := map[string]bool{}
			for name := range body {
				if field == "extraBody" {
					name = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(name), "!"))
					if name == "" || names[name] || slices.Contains(overrideReservedFields, name) {
						return errors.New("补充字段名称无效、重复或由网关管理")
					}
					names[name] = true
				}
				if name == "model" || name == "stream" {
					return errors.New("请求体覆盖不能修改 model 或 stream")
				}
			}
		}
	}
	return nil
}

func validOverrideDepth(v any, depth int) bool {
	if depth > 32 {
		return false
	}
	switch t := v.(type) {
	case map[string]any:
		for _, value := range t {
			if !validOverrideDepth(value, depth+1) {
				return false
			}
		}
	case []any:
		for _, value := range t {
			if !validOverrideDepth(value, depth+1) {
				return false
			}
		}
	}
	return true
}

func overrideValueOK(v any) bool {
	if v == nil {
		return true
	}
	s, ok := v.(string)
	if !ok || len(s) > 8192 {
		return false
	}
	for _, ch := range s {
		if ch != '\t' && (ch < ' ' || ch > '~') {
			return false
		}
	}
	return true
}

func (s *Server) channelPolicy(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := s.loadChannel(ctx, r.PathValue("id"))
	if channelReadError(w, err) {
		return
	}
	global, err := s.globalKeyPolicy(ctx)
	if channelReadError(w, err) {
		return
	}
	var override map[string]any
	if r.Method == http.MethodPut {
		var req struct{ Override map[string]any }
		if !decode(w, r, &req) {
			return
		}
		override = req.Override
		var raw *string
		if override != nil {
			if !validChannelPolicy(override) {
				fail(w, 400, "invalid_key_disable_policy", "渠道自动禁用规则无效")
				return
			}
			data, _ := json.Marshal(override)
			value := string(data)
			raw = &value
		}
		result, err := s.db.ExecContext(ctx, `UPDATE channels SET key_disable_policy=$2,key_disable_policy_revision=key_disable_policy_revision+1
            WHERE id=$1 AND key_disable_policy_revision=$3`, c.ID, raw, c.KeyDisablePolicyRevision)
		if channelReadError(w, err) {
			return
		}
		if n, _ := result.RowsAffected(); n != 1 {
			fail(w, 409, "channel_policy_changed", "渠道策略已变更，请刷新后重试")
			return
		}
	} else if len(c.KeyDisablePolicy) > 0 {
		if channelReadError(w, json.Unmarshal(c.KeyDisablePolicy, &override)) {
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
	writeJSON(w, 200, map[string]any{"channelId": c.ID, "mode": mode, "override": override, "globalPolicy": global, "effective": effective})
}

var policyRuleID = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

func validChannelPolicy(policy map[string]any) bool {
	var p struct {
		Enabled *bool
		Rules   []struct {
			ID, Name, Action, MatchLogic, RequestAction string
			StatusCodes                                 []int
			StatusCodeAtLeast                           *int
			BodyPatterns                                []string
			Threshold, WindowMinutes                    int
			DisableMinutes                              *int
			IncludeTransportFailures                    bool
		}
	}
	data, _ := json.Marshal(policy)
	if json.Unmarshal(data, &p) != nil || p.Enabled == nil || *p.Enabled && len(p.Rules) == 0 || len(p.Rules) > 100 {
		return false
	}
	seen := map[string]bool{}
	for _, rule := range p.Rules {
		if !policyRuleID.MatchString(rule.ID) || seen[rule.ID] || !validName(rule.Name) {
			return false
		}
		seen[rule.ID] = true
		if rule.Threshold < 1 || rule.Threshold > 1000 || rule.WindowMinutes < 1 || rule.WindowMinutes > 1440 {
			return false
		}
		if rule.Action != "TEMPORARY" && rule.Action != "PERMANENT" && rule.Action != "NONE" {
			return false
		}
		if (rule.Action == "TEMPORARY") != (rule.DisableMinutes != nil) || rule.DisableMinutes != nil && *rule.DisableMinutes < 1 {
			return false
		}
		if len(rule.BodyPatterns)+len(rule.StatusCodes) == 0 && rule.StatusCodeAtLeast == nil && !rule.IncludeTransportFailures {
			return false
		}
		for _, pattern := range rule.BodyPatterns {
			if _, err := regexp.Compile(pattern); err != nil || pattern == "" {
				return false
			}
		}
		if rule.StatusCodeAtLeast != nil {
			rule.StatusCodes = append(rule.StatusCodes, *rule.StatusCodeAtLeast)
		}
		for _, status := range rule.StatusCodes {
			if status < 100 || status > 599 {
				return false
			}
		}
	}
	return true
}
