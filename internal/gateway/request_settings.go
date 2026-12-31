package gateway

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
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
)

type promptRule struct {
	ID         string   `json:"id"`
	Name       string   `json:"name"`
	Enabled    bool     `json:"enabled"`
	Scope      string   `json:"scope"`
	Protocols  []string `json:"protocols"`
	ChannelIDs []string `json:"channelIds"`
	Priority   int      `json:"priority"`
	Action     string   `json:"action"`
	Prompt     string   `json:"prompt"`
}

type promptConfig struct {
	Enabled bool         `json:"enabled"`
	Rules   []promptRule `json:"rules"`
	Updated int64        `json:"updatedAt"`
}

var promptScopes = []string{"global", "protocols", "channels", "channel_protocols"}

func (p promptConfig) valid() bool {
	seen := map[string]bool{}
	for _, r := range p.Rules {
		rank := slices.Index(promptScopes, r.Scope)
		if seen[r.ID] || strings.TrimSpace(r.ID) == "" || utf8.RuneCountInString(r.ID) > 80 || !validName(r.Name) || rank < 0 {
			return false
		}
		seen[r.ID] = true
		if r.Action != "preserve" && (r.Action != "replace" || strings.TrimSpace(r.Prompt) == "") {
			return false
		}
		if (rank == 1 || rank == 3) != (len(r.Protocols) > 0) || (rank >= 2) != (len(r.ChannelIDs) > 0) {
			return false
		}
		for i, proto := range r.Protocols {
			if !knownProtocol(proto) || slices.Contains(r.Protocols[:i], proto) {
				return false
			}
		}
		for i, id := range r.ChannelIDs {
			if strings.TrimSpace(id) == "" || slices.Contains(r.ChannelIDs[:i], id) {
				return false
			}
		}
	}
	return true
}

func (p promptConfig) replacement(channel, proto string) string {
	if !p.Enabled {
		return ""
	}
	best := -1
	var match promptRule
	for _, r := range p.Rules {
		rank := slices.Index(promptScopes, r.Scope)
		if !r.Enabled || rank < best || rank == best && r.Priority <= match.Priority {
			continue
		}
		if rank >= 2 && !slices.Contains(r.ChannelIDs, channel) {
			continue
		}
		if (rank == 1 || rank == 3) && !slices.Contains(r.Protocols, proto) {
			continue
		}
		match, best = r, rank
	}
	if match.Action == "replace" {
		return match.Prompt
	}
	return ""
}

func applyPrompt(body fields, proto, prompt string) error {
	switch proto {
	case protocol.Chat, protocol.Responses:
		key := "input"
		var messages []any
		if proto == protocol.Chat {
			key = "messages"
			messages = []any{fields{"role": "system", "content": prompt}}
		} else {
			body["instructions"] = prompt
			messages = []any{}
		}
		existing, ok := body[key].([]any)
		if !ok && proto == protocol.Responses {
			return nil
		}
		if !ok && body[key] != nil {
			return errors.New("messages 必须是数组")
		}
		for _, v := range existing {
			m, _ := v.(fields)
			if m["role"] != "system" && m["role"] != "developer" {
				messages = append(messages, v)
			}
		}
		body[key] = messages
	case protocol.Messages:
		body["system"] = prompt
	case protocol.Gemini:
		for _, key := range []string{"cachedContent", "cached_content"} {
			if name, _ := body[key].(string); strings.TrimSpace(name) != "" {
				return errors.New("Gemini 显式缓存与系统提示词替换冲突")
			}
		}
		delete(body, "system_instruction")
		body["systemInstruction"] = fields{"parts": []any{fields{"text": prompt}}}
	}
	return nil
}

func (s *Server) promptSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	config := promptConfig{Rules: []promptRule{}}
	if r.Method == http.MethodPut {
		if !decode(w, r, &config) {
			return
		}
		config.Updated = 0
		data, _ := json.Marshal(config)
		if !config.valid() || len(data) > 65536 {
			fail(w, 400, "invalid_system_prompt_settings", "系统提示词规则、作用域或配置大小无效")
			return
		}
		config.Updated = nowMS()
		_, err := s.db.ExecContext(ctx, `insert into system_prompt_settings(id,settings,updated_at) values(1,$1,$2) on conflict(id) do update set settings=excluded.settings,updated_at=excluded.updated_at`, string(data), config.Updated)
		if err != nil {
			dbError(w, err)
			return
		}
		s.audit(r, "system_prompt_settings.update", "", "", nil)
	} else {
		var raw string
		var updated int64
		err := s.db.QueryRowContext(ctx, "select settings,updated_at from system_prompt_settings where id=1").Scan(&raw, &updated)
		if err == nil {
			err = json.Unmarshal([]byte(raw), &config)
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			dbError(w, err)
			return
		}
		config.Updated = updated
	}
	writeJSON(w, 200, config)
}

func (s *Server) requestSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("profileId")
	var err error
	switch {
	case id != "":
		if !slices.Contains(profileIDs, id) {
			fail(w, 400, "invalid_header_profile", "请求头预设无效")
			return
		}
		if r.Method == http.MethodDelete {
			_, err = s.db.ExecContext(ctx, "delete from upstream_header_profile_pins where profile_id=$1", id)
		} else {
			var req struct{ Version string }
			if !decode(w, r, &req) {
				return
			}
			_, err = s.db.ExecContext(ctx, `insert into upstream_header_profile_pins(profile_id,version,pinned_at) values($1,$2,$3)
    on conflict(profile_id) do update set version=excluded.version,pinned_at=excluded.pinned_at`, id, req.Version, nowMS())
			if sqlStateIs(err, "23503") {
				fail(w, 400, "invalid_header_profile", "请求头预设版本不存在")
				return
			}
		}
		s.audit(r, "upstream_header_profile.pin", "profile", id, nil)
	case r.Method == http.MethodPost:
		err = s.refreshHeaders(ctx)
		s.audit(r, "upstream_header_catalog.refresh", "", "", nil)
	case r.Method == http.MethodPut:
		var req struct{ Overrides fields }
		if !decode(w, r, &req) {
			return
		}
		if req.Overrides == nil {
			fail(w, 400, "invalid_request_overrides", "缺少请求覆盖配置")
			return
		}
		if err = validateChannelOverrides(req.Overrides); err != nil {
			fail(w, 400, "invalid_request_overrides", err.Error())
			return
		}
		data, _ := json.Marshal(req.Overrides)
		_, err = s.db.ExecContext(ctx, `insert into upstream_request_settings(id,overrides,updated_at) values(1,$1,$2)
   on conflict(id) do update set overrides=excluded.overrides,updated_at=excluded.updated_at`, string(data), nowMS())
		s.audit(r, "upstream_request_settings.update", "", "", nil)
	}
	if err != nil {
		dbError(w, err)
		return
	}
	var raw string
	var updated int64
	overrides := defaultChannelOverrides()
	err = s.db.QueryRowContext(ctx, "select overrides,updated_at from upstream_request_settings where id=1").Scan(&raw, &updated)
	if err == nil {
		err = json.Unmarshal([]byte(raw), &overrides)
	}
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		dbError(w, err)
		return
	}
	catalog, err := s.headerCatalog(ctx)
	if err != nil {
		dbError(w, err)
		return
	}
	writeJSON(w, 200, fields{"overrides": overrides, "profiles": catalog["profiles"], "headerCatalog": catalog, "updatedAt": updated})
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

func selectedProfile(layers []fields, proto, auth string) string {
	profile := "auto"
	for _, l := range layers {
		if name, ok := l["headerProfile"].(string); ok {
			profile = name
		}
	}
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
		session = "prismllm-" + newID()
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
	return strings.NewReplacer("${sessionId}", session, "${threadId}", logClip(thread, 128), "${subagentId}", logClip(in.Get("X-Claude-Code-Agent-Id"), 128))
}

var codexIdentity = regexp.MustCompile(`^(codex_cli_rs|codex_vscode|codex_exec|codex_app)/([0-9A-Za-z._+-]+)`)

func configureHeaders(header http.Header, base map[string]string, layers []fields, vars *strings.Replacer) error {
	explicit := map[string]bool{}
	for name, v := range base {
		header.Set(name, v)
	}
	hadOriginator := header.Get("Originator") != ""
	for _, l := range layers {
		if ua, ok := l["userAgent"].(string); ok {
			header.Set("User-Agent", ua)
		}
		values, _ := l["headers"].(fields)
		for name, v := range values {
			lower := strings.ToLower(name)
			if slices.Contains(overrideManagedHeaders, lower) {
				return errors.New("请求头由网关管理")
			}
			explicit[lower] = true
			if v == nil && lower != "user-agent" {
				header.Del(name)
				continue
			}
			value, _ := v.(string)
			header.Set(name, value)
		}
	}
	if id := codexIdentity.FindStringSubmatch(header.Get("User-Agent")); hadOriginator && id != nil {
		if !explicit["originator"] {
			header.Set("Originator", id[1])
		}
		if !explicit["version"] {
			header.Set("Version", id[2])
		}
	}
	for name, values := range header {
		if !explicit[strings.ToLower(name)] && name != "User-Agent" {
			continue
		}
		for i, value := range values {
			expanded := vars.Replace(value)
			if !overrideValueOK(expanded) {
				return errors.New("展开后的请求头值无效")
			}
			values[i] = expanded
		}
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
			if name != "" && !slices.Contains(overrideReservedFields, name) {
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

// The channel, global overrides and prompt all use the outgoing protocol. A
// model discovery GET shares the header policy and never gains a request body.
func (s *Server) configureUpstream(ctx context.Context, c Channel, proto string, header http.Header, data []byte, inbound http.Header, session string) ([]byte, error) {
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
	base, err := s.activeProfile(ctx, selectedProfile(layers, proto, c.AuthType))
	if err != nil {
		return nil, err
	}
	if err = configureHeaders(header, base, layers, vars); err != nil || body == nil {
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
	if replacement := prompt.replacement(c.ID, proto); replacement != "" {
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
	return protocol.Normalize(proto, host, model, data)
}
