package protocol

import (
	"encoding/json"
	"strconv"
	"strings"
)

// RequestReasoning reports the caller's explicit mode and effort without rewriting the request.
func RequestReasoning(request map[string]any, protocol string) (mode, effort string, valid bool) {
	return RequestReasoningWithHeader(request, protocol, "", false)
}

// RequestReasoningWithHeader uses Codex metadata for the logged mode only.
// A WebSocket handshake header belongs to the first turn on the connection.
func RequestReasoningWithHeader(request map[string]any, protocol, header string, allowHeader bool) (mode, effort string, valid bool) {
	mode, valid = "standard", true
	var fields []any
	var raw any
	switch protocol {
	case Responses:
		settings := obj(request["reasoning"])
		fields = append(fields, settings["effort"])
		input := list(request["input"])
		for i := len(input) - 1; i >= 0; i-- {
			item := obj(input[i])
			update := obj(item["reasoning"])
			if item["type"] == "configuration_update" && update != nil {
				settings = update
				fields = append(fields, update["effort"])
				break
			}
		}
		raw = settings["effort"]
		persistent := obj(obj(settings["experimental"])["persistent"])
		switch {
		case strings.TrimSpace(str(persistent["deadline"])) != "":
			mode = "persistent"
		case strings.EqualFold(str(settings["mode"]), "persistent"), strings.EqualFold(str(settings["mode"]), "persistence"):
			mode = "persistent"
		case strings.EqualFold(str(settings["mode"]), "ultra"):
			mode = "ultra"
		case reasoningAlias(raw, protocol) != "":
			mode = reasoningAlias(raw, protocol)
		case obj(request["multi_agent"])["enabled"] == true:
			mode = "ultra"
		case codexUltra(request, header, allowHeader):
			mode = "ultra"
		}
	case Chat:
		raw = request["reasoning_effort"]
		fields = append(fields, raw)
		mode = first(reasoningAlias(raw, protocol), mode)
	case Messages:
		thinking := obj(request["thinking"])
		fields = []any{obj(request["output_config"])["effort"], thinking["effort"]}
		raw = effortOf(Messages, request)
	case Gemini:
		raw = obj(obj(request["generationConfig"])["thinkingConfig"])["thinkingLevel"]
		fields = append(fields, raw)
	}
	for _, field := range fields {
		if field == nil {
			continue
		}
		switch strings.ToLower(str(field)) {
		case "none", "minimal", "low", "medium", "high", "xhigh", "max":
		default:
			valid = valid && reasoningAlias(field, protocol) != ""
		}
	}
	if reasoningAlias(raw, protocol) == "" {
		effort = str(raw)
	}
	return mode, effort, valid
}

// codexUltra gives a turn-specific body value precedence over the header copy.
func codexUltra(request object, header string, allowHeader bool) bool {
	metadata := obj(request["client_metadata"])["x-codex-turn-metadata"]
	turn := obj(metadata)
	if text, ok := metadata.(string); ok && len(text) <= 256<<10 {
		turn, _ = decode([]byte(text))
	}
	effort, ok := turn["reasoning_effort"].(string)
	if !ok && allowHeader && header != "" && len(header) <= 8192 {
		turn, _ = decode([]byte(header))
		effort = str(turn["reasoning_effort"])
	}
	return strings.EqualFold(effort, "ultra")
}

func reasoningAlias(value any, protocol string) string {
	if protocol == Chat || protocol == Responses {
		switch strings.ToLower(str(value)) {
		case "ultra":
			return "ultra"
		case "persistent", "persistence":
			return "persistent"
		case "disabled":
			if protocol == Responses {
				return "persistent"
			}
		}
	}
	return ""
}

func thinkingBudgetEffort(thinking map[string]any) string {
	if thinking["type"] == "disabled" {
		return "none"
	}
	value := str(thinking["budget_tokens"])
	if n, ok := thinking["budget_tokens"].(json.Number); ok {
		value = n.String()
	}
	budget, err := strconv.ParseInt(value, 10, 64)
	switch {
	case err != nil:
		return ""
	case budget <= 1024:
		return "low"
	case budget <= 4096:
		return "medium"
	case budget <= 8192:
		return "high"
	case budget <= 16384:
		return "xhigh"
	default:
		return "max"
	}
}
