package upstream

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

func (s *Service) requestSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("profileId")
	var err error
	switch {
	case id != "":
		if !slices.Contains(profileIDs, id) {
			httpapi.Fail(w, 400, "invalid_header_profile", "请求头预设无效")
			return
		}
		if r.Method == http.MethodDelete {
			_, err = s.db.ExecContext(ctx, "delete from upstream_header_profile_pins where profile_id=$1", id)
		} else {
			var req struct{ Version string }
			if !httpapi.Decode(w, r, &req) {
				return
			}
			_, err = s.db.ExecContext(ctx, `insert into upstream_header_profile_pins(profile_id,version,pinned_at) values($1,$2,$3)
    on conflict(profile_id) do update set version=excluded.version,pinned_at=excluded.pinned_at`, id, req.Version, time.Now().UnixMilli())
			if store.SQLStateIs(err, "23503") {
				httpapi.Fail(w, 400, "invalid_header_profile", "请求头预设版本不存在")
				return
			}
		}
		admin.Audit(r, "upstream_header_profile.pin", "profile", id, nil)
	case r.Method == http.MethodPost:
		err = s.refreshHeaders(ctx)
		admin.Audit(r, "upstream_header_catalog.refresh", "", "", nil)
	case r.Method == http.MethodPut:
		var req struct{ Overrides fields }
		if !httpapi.Decode(w, r, &req) {
			return
		}
		if req.Overrides == nil {
			httpapi.Fail(w, 400, "invalid_request_overrides", "缺少请求覆盖配置")
			return
		}
		if err = channel.ValidateOverrides(req.Overrides); err != nil {
			httpapi.Fail(w, 400, "invalid_request_overrides", err.Error())
			return
		}
		data, _ := json.Marshal(req.Overrides)
		_, err = s.db.ExecContext(ctx, `insert into upstream_request_settings(id,overrides,updated_at) values(1,$1,$2)
   on conflict(id) do update set overrides=excluded.overrides,updated_at=excluded.updated_at`, string(data), time.Now().UnixMilli())
		admin.Audit(r, "upstream_request_settings.update", "", "", nil)
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	var raw string
	var updated int64
	overrides := channel.DefaultOverrides()
	err = s.db.QueryRowContext(ctx, "select overrides,updated_at from upstream_request_settings where id=1").Scan(&raw, &updated)
	if err == nil {
		err = json.Unmarshal([]byte(raw), &overrides)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		httpapi.DBError(w, err)
		return
	}
	catalog, err := s.headerCatalog(ctx)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, 200, fields{"overrides": overrides, "profiles": catalog["profiles"], "headerCatalog": catalog, "updatedAt": updated})
}

func overrideLayers(global, channel fields, proto string) []fields {
	layers := []fields{}
	if channel["inheritGlobal"] != false {
		layers = append(layers, global)
	}
	layers = append(layers, channel)
	var result []fields
	for _, layer := range layers {
		result = append(result, layer)
		protocols, _ := layer["protocols"].(fields)
		if specific, ok := protocols[proto].(fields); ok {
			result = append(result, specific)
		}
	}
	return result
}

func requestedProfile(layers []fields) string {
	profile := "auto"
	for _, l := range layers {
		if name, ok := l["headerProfile"].(string); ok {
			profile = name
		}
	}
	return profile
}

func selectedProfile(profile, proto, auth string) string {
	if profile != "auto" {
		return profile
	}
	if proto == protocol.Messages || proto == "" && auth == "anthropic" {
		return "claude"
	}
	if proto == protocol.Gemini || proto == "" && auth == "google" {
		return "google"
	}
	return "codex"
}

func overrideVariables(session string, in http.Header, body fields) *strings.Replacer {
	if session == "" {
		session = "prismllm-" + store.NewID()
	}
	thread := strings.TrimSpace(in.Get("Thread-Id"))
	info := in.Get("X-Codex-Turn-Metadata")
	if info == "" {
		metadata, _ := body["client_metadata"].(fields)
		info, _ = metadata["x-codex-turn-metadata"].(string)
	}
	var turn struct {
		Thread string `json:"thread_id"`
	}
	if len(info) <= 8192 && json.Unmarshal([]byte(info), &turn) == nil && len(turn.Thread) <= 128 && strings.TrimSpace(turn.Thread) != "" {
		thread = strings.TrimSpace(turn.Thread)
	}
	if thread == "" {
		thread = session
	}
	return strings.NewReplacer("${sessionId}", session, "${threadId}", requestlog.Clip(thread, 128), "${subagentId}", requestlog.Clip(in.Get("X-Claude-Code-Agent-Id"), 128))
}

var codexIdentity = regexp.MustCompile(`^(codex_cli_rs|codex_vscode|codex-tui)/([0-9]+(?:\.[0-9]+){1,3}(?:-[0-9A-Za-z.]+)?)(?:\s|$)`)

func configureHeaders(header http.Header, base map[string]string, native http.Header, beta bool, layers []fields, vars *strings.Replacer) error {
	configured := http.Header{}
	if beta {
		configured.Set("OpenAI-Beta", multiAgentBeta)
	}
	for name, value := range base {
		configured.Set(name, value)
	}
	_, hadOriginator := configured["Originator"]
	if native != nil {
		for name, values := range native {
			configured.Del(name)
			header[name] = values
		}
		configured.Del("Version")
	}
	explicit := map[string]bool{}
	for _, layer := range layers {
		if ua, ok := layer["userAgent"].(string); ok {
			configured.Set("User-Agent", ua)
		}
		values, _ := layer["headers"].(fields)
		for name, v := range values {
			lower := strings.ToLower(name)
			if channel.ManagedHeader(lower) {
				return errors.New("请求头由网关管理")
			}
			explicit[lower] = true
			if v == nil && lower != "user-agent" {
				configured.Del(name)
				header.Del(name)
				continue
			}
			value, _ := v.(string)
			configured.Set(name, value)
		}
	}
	if id := codexIdentity.FindStringSubmatch(configured.Get("User-Agent")); (hadOriginator || native != nil) && id != nil {
		if !explicit["originator"] {
			configured.Set("Originator", id[1])
		}
		if !explicit["version"] {
			configured.Set("Version", id[2])
		}
	}
	for name, values := range configured {
		value := vars.Replace(values[0])
		if !channel.OverrideValueOK(value) {
			return errors.New("展开后的请求头值无效")
		}
		header.Set(name, value)
	}
	return nil
}

func mergeBodyPatch(body, patch fields) {
	for key, value := range patch {
		switch v := value.(type) {
		case nil:
			delete(body, key)
		case fields:
			nested, _ := body[key].(fields)
			if nested == nil {
				nested = fields{}
				body[key] = nested
			}
			mergeBodyPatch(nested, v)
		default:
			body[key] = value
		}
	}
}

func expandedValue(v any, vars *strings.Replacer) any {
	switch t := v.(type) {
	case string:
		return vars.Replace(t)
	case fields:
		result := fields{}
		for k, value := range t {
			result[k] = expandedValue(value, vars)
		}
		return result
	case []any:
		result := make([]any, len(t))
		for i, value := range t {
			result[i] = expandedValue(value, vars)
		}
		return result
	default:
		return t
	}
}

func configureBody(body fields, layers []fields, vars *strings.Replacer) {
	type supplement struct {
		force bool
		value any
	}
	extra := map[string]supplement{}
	for _, layer := range layers {
		patch, _ := layer["body"].(fields)
		mergeBodyPatch(body, patch)
		values, _ := layer["extraBody"].(fields)
		for raw, v := range values {
			name := strings.TrimSpace(raw)
			forced := strings.HasPrefix(name, "!")
			name = strings.TrimSpace(strings.TrimPrefix(name, "!"))
			if name != "" && !channel.ReservedField(name) {
				extra[name] = supplement{forced, v}
			}
		}
	}
	for name, spec := range extra {
		if _, exists := body[name]; !exists || spec.force {
			body[name] = expandedValue(spec.value, vars)
		}
	}
}

// RequestDiagnostics reports which settings contributed to a prepared request.
type RequestDiagnostics struct {
	SystemPromptApplied bool
	OverridesConfigured bool
}

// The channel, global overrides and prompt all use the outgoing protocol. A
// model discovery GET shares the header policy and never gains a request body.
func (s *Service) Configure(ctx context.Context, c channel.Channel, proto string, header http.Header, data []byte, inbound http.Header, session string, nativeResponses bool, diagnostics *RequestDiagnostics) ([]byte, error) {
	var globalRaw, promptRaw string
	err := s.db.QueryRowContext(ctx, `select coalesce((select overrides from upstream_request_settings where id=1),'{}'),
 coalesce((select settings from system_prompt_settings where id=1),'{}')`).Scan(&globalRaw, &promptRaw)
	if err != nil {
		return nil, err
	}
	var global, body fields
	var prompt promptConfig
	if err = json.Unmarshal([]byte(globalRaw), &global); err != nil {
		return nil, err
	}
	if err = json.Unmarshal([]byte(promptRaw), &prompt); err != nil {
		return nil, err
	}
	if data != nil {
		decoder := json.NewDecoder(bytes.NewReader(data))
		decoder.UseNumber()
		if err = decoder.Decode(&body); err != nil || body == nil {
			return nil, errors.New("请求体必须是 JSON 对象")
		}
	}
	layers := overrideLayers(global, c.RequestOverrides, proto)
	vars := overrideVariables(session, inbound, body)
	profile := requestedProfile(layers)
	base, err := s.activeProfile(ctx, selectedProfile(profile, proto, c.AuthType))
	if err != nil {
		return nil, err
	}
	var native http.Header
	var beta bool
	if nativeResponses {
		hop := httpapi.ConnectionHeaders(inbound)
		beta = hasMultiAgentBeta(inbound, hop)
		if profile == "auto" {
			native = nativeCodexHeaders(inbound, hop)
		}
	}
	if err = configureHeaders(header, base, native, beta, layers, vars); err != nil || body == nil {
		return nil, err
	}
	configureBody(body, layers, vars)
	if proto == protocol.Chat {
		if budget, ok := body["max_completion_tokens"].(json.Number); ok {
			if n, _ := budget.Int64(); n > 0 {
				delete(body, "max_tokens")
			}
		}
	}
	replacement := prompt.replacement(c.ID, proto)
	if diagnostics != nil {
		diagnostics.SystemPromptApplied = replacement != ""
		diagnostics.OverridesConfigured = slices.ContainsFunc(layers, func(layer fields) bool {
			body, _ := layer["body"].(fields)
			extra, _ := layer["extraBody"].(fields)
			headers, _ := layer["headers"].(fields)
			return len(body)+len(extra)+len(headers) > 0 || layer["headerProfile"] != nil || layer["userAgent"] != nil
		})
	}
	if replacement != "" {
		if err = applyPrompt(body, proto, replacement); err != nil {
			return nil, err
		}
	}
	model, _ := body["model"].(string)
	host := c.ProtocolBaseURLs[proto]
	if host == "" {
		host = c.BaseURL
	}
	data, err = json.Marshal(body)
	if err != nil {
		return nil, err
	}
	if native != nil && !slices.ContainsFunc(layers, func(layer fields) bool {
		patch, _ := layer["body"].(fields)
		_, changesTools := patch["tools"]
		return changesTools
	}) {
		return data, nil
	}
	return protocol.Normalize(proto, host, model, data)
}
