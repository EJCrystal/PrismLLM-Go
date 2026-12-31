package upstream

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"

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
		if seen[r.ID] || strings.TrimSpace(r.ID) == "" || utf8.RuneCountInString(r.ID) > 80 || !httpapi.ValidName(r.Name) || rank < 0 {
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
			if !channel.KnownProtocol(proto) || slices.Contains(r.Protocols[:i], proto) {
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

func (s *Service) promptSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	config := promptConfig{Rules: []promptRule{}}
	if r.Method == http.MethodPut {
		if !httpapi.Decode(w, r, &config) {
			return
		}
		config.Updated = 0
		data, _ := json.Marshal(config)
		if !config.valid() || len(data) > 65536 {
			httpapi.Fail(w, 400, "invalid_system_prompt_settings", "系统提示词规则、作用域或配置大小无效")
			return
		}
		config.Updated = time.Now().UnixMilli()
		_, err := s.db.ExecContext(ctx, `insert into system_prompt_settings(id,settings,updated_at) values(1,$1,$2) on conflict(id) do update set settings=excluded.settings,updated_at=excluded.updated_at`, string(data), config.Updated)
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		admin.Audit(r, "system_prompt_settings.update", "", "", nil)
	} else {
		var raw string
		var updated int64
		err := s.db.QueryRowContext(ctx, "select settings,updated_at from system_prompt_settings where id=1").Scan(&raw, &updated)
		if err == nil {
			err = json.Unmarshal([]byte(raw), &config)
		}
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			httpapi.DBError(w, err)
			return
		}
		config.Updated = updated
	}
	httpapi.JSON(w, 200, config)
}
