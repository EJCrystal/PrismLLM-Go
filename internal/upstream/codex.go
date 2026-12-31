package upstream

import (
	"net/http"
	"strings"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
)

const multiAgentBeta = "responses_multi_agent=v1"

var codexResponseHeaders = strings.Fields("version session-id session_id thread-id x-client-request-id x-codex-window-id x-codex-turn-metadata x-codex-beta-features x-codex-exclude x-codex-exclude-stream-fields x-openai-internal-codex-responses-lite x-openai-subagent x-codex-parent-thread-id")

func nativeCodexHeaders(in http.Header, hop map[string]bool) http.Header {
	read := func(name string) string {
		values := in.Values(name)
		if hop[name] || len(values) != 1 || strings.TrimSpace(values[0]) == "" || !channel.OverrideValueOK(values[0]) {
			return ""
		}
		return values[0]
	}
	originator := read("originator")
	switch strings.ToLower(originator) {
	case "codex-tui", "codex_exec", "codex_cli_rs", "codex_vscode", "codex desktop", "codex_desktop", "codex-app-server":
	default:
		return nil
	}
	agent := read("user-agent")
	if !strings.HasPrefix(strings.ToLower(agent), "codex") {
		return nil
	}
	headers := http.Header{"User-Agent": {agent}, "Originator": {originator}}
	for _, name := range codexResponseHeaders {
		if value := read(name); value != "" {
			headers.Set(name, value)
		}
	}
	return headers
}

func hasMultiAgentBeta(in http.Header, hop map[string]bool) bool {
	if hop["openai-beta"] {
		return false
	}
	for _, line := range in.Values("OpenAI-Beta") {
		for value := range strings.SplitSeq(line, ",") {
			if strings.TrimSpace(value) == multiAgentBeta {
				return true
			}
		}
	}
	return false
}
