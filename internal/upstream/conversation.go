package upstream

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

func threadID(in http.Header, body fields) string {
	thread := strings.TrimSpace(in.Get("Thread-Id"))
	limit := 8192
	info := in.Get("X-Codex-Turn-Metadata")
	if info == "" {
		limit = 256 << 10
		metadata, _ := body["client_metadata"].(fields)
		info, _ = metadata["x-codex-turn-metadata"].(string)
	}
	var turn struct {
		Thread string `json:"thread_id"`
	}
	if len(info) <= limit && json.Unmarshal([]byte(info), &turn) == nil && len(turn.Thread) <= 128 && strings.TrimSpace(turn.Thread) != "" {
		thread = strings.TrimSpace(turn.Thread)
	}

	return requestlog.Clip(thread, 128)
}

// Conversation derives a session once per turn, shared by every upstream attempt.
// Random fallback IDs are safe for template expansion but never pin a route.
func Conversation(in http.Header, body fields, caller string) (session, affinity string) {
	for _, name := range []string{"X-Opencode-Session", "X-Session-Affinity", "X-Session-Id", "Session_id", "Session-Id", "X-Claude-Code-Session-Id", "X-Conversation-Id", "Conversation-Id", "X-Deepseek-Harness-Session-Id"} {
		if value := strings.TrimSpace(in.Get(name)); value != "" {
			session = requestlog.Clip(value, 128)
			break
		}
	}
	if session == "" {
		metadata, _ := body["metadata"].(fields)
		value, _ := metadata["session_id"].(string)
		session = requestlog.Clip(strings.TrimSpace(value), 128)
	}
	if session == "" {
		if opening := openingIdentity(body); opening != "" {
			session = "prismllm-" + credential.Hash(caller + string(rune(0)) + opening)[:24]
		}
	}
	affinity = strings.TrimSpace(in.Get("X-Prompt-Cache-Key"))
	if affinity == "" {
		value, _ := body["prompt_cache_key"].(string)
		affinity = strings.TrimSpace(value)
	}
	if affinity == "" {
		affinity = threadID(in, body)
	}
	if affinity == "" {
		affinity = session
	}
	if session == "" {
		session = "prismllm-" + store.NewID()
	}
	return session, affinity
}

// openingIdentity normalizes equivalent user text across all four protocols.
func openingIdentity(body fields) string {
	var content any
	for _, key := range []string{"messages", "contents", "input"} {
		turns, ok := body[key].([]any)
		if !ok {
			continue
		}
		for _, raw := range turns {
			turn, ok := raw.(fields)
			role, named := turn["role"]
			if !ok || role != "user" && (key != "contents" || named) {
				continue
			}
			content = turn["content"]
			if content == nil {
				content = turn["parts"]
			}
			if content == nil {
				content = turn
			}
			break
		}
		break
	}
	if content == nil {
		text, ok := body["input"].(string)
		if !ok {
			return ""
		}
		content = text
	}
	parts, ok := content.([]any)
	if !ok {
		parts = []any{content}
	}
	identity := make([]any, len(parts))
	for i, part := range parts {
		identity[i] = part
		block, _ := part.(fields)
		text, ok := block["text"].(string)
		kind, typed := block["type"]
		if ok && (len(block) == 1 || len(block) == 2 && typed && (kind == "text" || kind == "input_text")) {
			identity[i] = text
		}
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(identity); err != nil {
		return ""
	}
	return strings.TrimSpace(buf.String())
}
