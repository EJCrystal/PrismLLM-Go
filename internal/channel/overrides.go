package channel

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
)

func DefaultOverrides() map[string]any {
	return map[string]any{"inheritGlobal": true, "headerProfile": nil, "userAgent": nil, "headers": map[string]any{}, "protocols": map[string]any{}, "body": map[string]any{}, "extraBody": map[string]any{}}
}

var extraHeaderName = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)

var overrideManagedHeaders = strings.Fields("authorization proxy-authorization x-api-key x-goog-api-key cookie set-cookie host content-length content-type content-encoding transfer-encoding connection te trailer accept-encoding upgrade expect traceparent")
var passthroughProtected = strings.Fields("keep-alive http2-settings origin referer via forwarded true-client-ip x-request-id x-correlation-id baggage b3 tracestate x-real-ip x-client-ip openai-organization openai-project chatgpt-account-id x-reasoning-included")
var passthroughPrefixes = strings.Fields("proxy- sec- cf- cloudfront- x-amz- x-amzn- x-envoy- x-prism- x-prismllm- x-forwarded- x-original- x-remote- x-b3- x-datadog- x-cloud-trace- x-goog-iap- x-ssl- x-tls- x-vercel- x-ms-client- x-apigateway-")
var passthroughSensitive = strings.Fields("key apikey auth authorization authuser authenticate authenticated bearer token secret password passwd credential credentials signature cookie jwt csrf xsrf session identity user account internal private principal cert trace traceparent tracestate baggage forwarded proxy ip email oauth sso")
var passthroughSuffixes = strings.Fields("apikey token secret password credential signature cookie sessionid")

func AllowedExtraHeader(name string) bool {
	if !extraHeaderName.MatchString(name) {
		return false
	}
	name = strings.NewReplacer("_", "-", ".", "-").Replace(name)
	if ManagedHeader(name) || slices.Contains(passthroughProtected, name) {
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

func ValidateOverrides(o map[string]any) error {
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
			if !KnownProtocol(p) || !ok {
				return errors.New("协议覆盖参数无效")
			}
			layers = append(layers, layer)
		}
	}
	for _, layer := range layers {
		if v := layer["headerProfile"]; v != nil && v != "none" && v != "auto" && v != "codex" && v != "google" && v != "claude" {
			return errors.New("请求头预设无效")
		}
		if !OverrideValueOK(layer["userAgent"]) {
			return errors.New("User-Agent 无效")
		}
		seen := map[string]bool{}
		headers, ok := layer["headers"].(map[string]any)
		if !ok && layer["headers"] != nil || len(headers) > 64 {
			return errors.New("请求头配置无效")
		}
		for n, v := range headers {
			name := strings.ToLower(n)
			if !ValidHeaderName(name) || !OverrideValueOK(v) || seen[name] || ManagedHeader(name) {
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
					if name == "" || names[name] || ReservedField(name) {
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

func OverrideValueOK(v any) bool {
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

func ValidHeaderName(name string) bool { return overrideHeaderName.MatchString(name) }

func ManagedHeader(name string) bool { return slices.Contains(overrideManagedHeaders, name) }

func ReservedField(name string) bool { return slices.Contains(overrideReservedFields, name) }
