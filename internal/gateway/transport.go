package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
	"github.com/EJCrystal/PrismLLM-Go/internal/upstream"
)

func (s *Server) upstreamClient(ctx context.Context, proxyID string) (*http.Client, error) {
	transport := s.transport
	if proxyID != "" {
		proxy, err := s.proxyURL(ctx, proxyID)
		if err != nil {
			return nil, err
		}
		transport = s.transport.Clone()
		transport.Proxy = http.ProxyURL(proxy)
	}
	return &http.Client{Transport: transport, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

func upstreamURL(c channel.Channel, p, model string, stream bool) string {
	base := c.ProtocolBaseURLs[p]
	if base == "" {
		base = c.BaseURL
	}
	base = strings.TrimRight(base, "/")
	switch p {
	case protocol.Gemini:
		action := "generateContent"
		if stream {
			action = "streamGenerateContent?alt=sse"
		}
		return base + "/models/" + url.PathEscape(strings.TrimPrefix(model, "models/")) + ":" + action
	case protocol.Messages:
		return base + "/messages"
	case protocol.Responses:
		return base + "/responses"
	default:
		return base + "/chat/completions"
	}
}

const defaultAnthropicVersion = "2023-06-01"

func upstreamAuthType(c channel.Channel, p string) string {
	if auth := c.ProtocolAuthTypes[p]; auth != "" {
		return auth
	}
	return c.AuthType
}

func setCredential(header http.Header, auth, credential string) {
	switch auth {
	case "anthropic":
		header.Set("X-Api-Key", credential)
	case "google":
		header.Set("X-Goog-Api-Key", credential)
	default:
		header.Set("Authorization", "Bearer "+credential)
	}
}

func setAuth(header http.Header, c channel.Channel, p, credential string) {
	auth := upstreamAuthType(c, p)
	setCredential(header, auth, credential)
	if !c.RequestPassthrough && (p == protocol.Messages || auth == "anthropic") && header.Get("Anthropic-Version") == "" {
		header.Set("Anthropic-Version", defaultAnthropicVersion)
	}
}

var passthroughAllowed = map[string][]string{
	protocol.Chat:      strings.Fields("openai-beta session-id session_id thread-id"),
	protocol.Responses: strings.Fields("openai-beta session-id session_id thread-id originator version x-codex-window-id x-codex-turn-metadata x-codex-turn-state x-codex-beta-features x-codex-exclude x-codex-exclude-stream-fields"),
	protocol.Messages:  strings.Fields("anthropic-version anthropic-beta"),
	protocol.Gemini:    {"x-goog-api-client"},
}
var commonBusinessHeaders = strings.Fields("accept user-agent idempotency-key x-client-request-id")

func passHeaders(in, out http.Header, c channel.Channel, p string, ws bool) *proxyFailure {
	hop := httpapi.ConnectionHeaders(in)
	if !ws && !hop["content-type"] && len(in.Values("Content-Type")) > 0 {
		value := in.Get("Content-Type")
		kind, params, err := mime.ParseMediaType(value)
		charset := strings.ToLower(params["charset"])
		valid := kind == "application/json" || strings.HasPrefix(kind, "application/") && strings.HasSuffix(kind, "+json")
		if err != nil || !valid || len(in.Values("Content-Type")) != 1 || (charset != "" && charset != "utf-8" && charset != "utf8") {
			return failure(400, "invalid_passthrough_content_type", "透传需要单个有效的 UTF-8 JSON Content-Type")
		}
		out.Set("Content-Type", value)
	}
	for name, values := range in {
		key := strings.ToLower(name)
		if hop[key] || channel.ManagedHeader(key) {
			continue
		}
		if slices.Contains(commonBusinessHeaders, key) || slices.Contains(passthroughAllowed[p], key) || slices.Contains(c.RequestPassthroughHeaders, key) && channel.AllowedExtraHeader(key) {
			out[name] = slices.Clone(values)
		}
	}
	return nil
}

func passQuery(target *url.URL, raw string) (string, error) {
	if raw == "" {
		return "none", nil
	}
	reserved := map[string]bool{"key": true, "x-api-key": true, "x-goog-api-key": true, "api_key": true, "apikey": true, "api-key": true, "token": true, "access_token": true, "auth": true, "authorization": true, "signature": true}
	for key := range target.Query() {
		reserved[strings.ToLower(key)] = true
	}
	// Keep the exact encoding, duplicate fields and their order for upstream SDKs.
	var parts []string
	for _, part := range strings.Split(raw, "&") {
		if strings.ContainsAny(part, "#<>\"{}|\\^"+"\x60") || strings.IndexFunc(part, func(r rune) bool { return r < '!' || r > '~' }) >= 0 {
			return "", errors.New("invalid query")
		}
		name, _, _ := strings.Cut(strings.TrimLeft(part, "="), "=")
		decoded, err := url.QueryUnescape(name)
		if err != nil {
			return "", err
		}
		if _, err = url.QueryUnescape(part); err != nil {
			return "", err
		}
		if !reserved[strings.ToLower(strings.TrimSpace(decoded))] {
			parts = append(parts, part)
		}
	}
	copied := strings.Join(parts, "&")
	if copied != "" {
		if target.RawQuery != "" {
			target.RawQuery += "&"
		}
		target.RawQuery += copied
	}
	if copied == raw {
		return "preserved", nil
	}
	return "filtered", nil
}
func passResponseHeaders(out, in http.Header) {
	hop := httpapi.ConnectionHeaders(in)
	if values := in.Values("X-Codex-Turn-State"); !hop["x-codex-turn-state"] && len(values) == 1 && strings.TrimSpace(values[0]) != "" {
		out.Set("X-Codex-Turn-State", values[0])
	}
	if values := in.Values("X-Reasoning-Included"); !hop["x-reasoning-included"] && len(values) > 0 && !slices.ContainsFunc(values, func(v string) bool { return !strings.EqualFold(strings.TrimSpace(v), "true") }) {
		out.Set("X-Reasoning-Included", "true")
	}
}

func (t *proxyTurn) prepare(ctx context.Context, c routing.Candidate, body []byte, stream bool, details *requestlog.Forwarding) (*http.Request, *proxyFailure) {
	ch := *c.Channel
	endpoint := upstreamURL(ch, c.Target, c.Upstream, stream)
	header := make(http.Header)
	auth := upstreamAuthType(ch, c.Target)
	if t.ws == nil {
		header.Set("Content-Type", "application/json")
	}
	details.Transport = "http"
	if t.ws != nil {
		details.Transport = "websocket"
	} else if stream {
		details.Transport = "sse"
	}
	if ch.RequestPassthrough {
		details.BodyHandling = "original"
		if f := passHeaders(t.r.Header, header, ch, c.Target, t.ws != nil); f != nil {
			return nil, f
		}
		forwarded := 0
		hop := httpapi.ConnectionHeaders(t.r.Header)
		for name := range t.r.Header {
			if len(header.Values(name)) != 0 && !(strings.EqualFold(name, "Content-Type") && hop["content-type"]) {
				forwarded++
			}
		}
		filtered := len(t.r.Header) - forwarded
		if t.r.Host != "" {
			filtered++
		}
		details.ForwardedHeaders, details.FilteredHeaders = &forwarded, &filtered
	} else {
		details.BodyHandling, details.QueryHandling = "serialized", "managed"
		if c.Target == protocol.Messages || auth == "anthropic" {
			version := t.r.Header.Get("Anthropic-Version")
			if strings.TrimSpace(version) == "" {
				version = defaultAnthropicVersion
			}
			header.Set("Anthropic-Version", version)
		}
		if beta := t.r.Header.Get("Anthropic-Beta"); c.Target == protocol.Messages && strings.TrimSpace(beta) != "" {
			header.Set("Anthropic-Beta", beta)
		}
		if t.ws == nil && stream {
			header.Set("Accept", "text/event-stream")
		}
		var err error
		if t.log.Protocol == protocol.Gemini && c.Target != protocol.Gemini {
			input, decodeErr := httpapi.DecodeObject(body)
			if decodeErr != nil {
				return nil, failure(400, "invalid_json", "Gemini 请求格式错误")
			}
			input["stream"] = stream
			body, err = json.Marshal(input)
			if err != nil {
				return nil, failure(400, "invalid_json", "Gemini 请求格式错误")
			}
		}
		body, err = protocol.ForChannel(ch.ID).Request(t.log.Protocol, c.Target, c.Upstream, body)
		if err != nil {
			return nil, &proxyFailure{status: 400, code: "protocol_conversion_unsupported", message: err.Error(), retry: true}
		}
		var settings upstream.RequestDiagnostics
		body, err = t.server.upstream.Configure(ctx, ch, c.Target, header, body, t.r.Header, t.session, t.log.Protocol == protocol.Responses && c.Target == protocol.Responses, &settings)
		if err != nil {
			return nil, failure(503, "upstream_configuration_failed", "无法应用上游请求配置")
		}
		details.OverridesConfigured, details.SystemPromptApplied = &settings.OverridesConfigured, &settings.SystemPromptApplied
		if len(body) > bodyLimit() {
			return nil, failure(413, "request_too_large", "改写后的请求体超过限制")
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return nil, failure(502, "upstream_configuration_failed", "上游地址无效")
	}
	if ch.RequestPassthrough {
		details.QueryHandling, err = passQuery(req.URL, t.r.URL.RawQuery)
		if err != nil {
			return nil, failure(400, "invalid_passthrough_query", "请求查询参数编码无效")
		}
	}
	credential, err := t.server.credential(*c.Key)
	if err != nil {
		return nil, &proxyFailure{status: 503, code: "credential_unavailable", message: "无法读取上游凭据", retry: true}
	}
	setCredential(header, auth, credential)
	req.Header = header
	return req, nil
}
