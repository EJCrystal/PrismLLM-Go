package protocol

import (
	"encoding/json"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

var (
	legacyDialect  = regexp.MustCompile("^https?://json-schema[.]org/draft-0[0-4]/(hyper-)?schema#?$")
	thinkTags      = regexp.MustCompile("(?is)<think>(.*?)</think>")
	reasoningModel = regexp.MustCompile("(?i)deepseek|reasoner|r1|qwq|thinking")
	claudeModel    = regexp.MustCompile("(?i)(^|[/.:-])claude-")
)

// Normalize applies the common upstream policy after channel overrides. Return
// the original bytes whenever there is no applicable rewrite.
func Normalize(to, host, model string, body []byte) ([]byte, error) {
	in, err := decode(body)
	if err != nil {
		return nil, err
	}
	if u, err := url.Parse(host); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	host = strings.ToLower(host)
	changed := normalizeTools(to, list(in["tools"]))
	switch to {
	case Chat:
		for _, v := range list(in["functions"]) {
			changed = normalizeSchema(obj(obj(v)["parameters"]), false) || changed
		}
		reasoning := !strings.Contains(host, "mistral") && (strings.Contains(host, "deepseek") || reasoningModel.MatchString(model) || reasoningModel.MatchString(str(in["model"])))
		afterTool := false
		for _, v := range list(in["messages"]) {
			msg := obj(v)
			switch msg["role"] {
			case "developer":
				msg["role"] = "system"
				changed = true
			case "tool":
				afterTool = true
			case "user":
				afterTool = false
			case "assistant":
				if reasoning && (afterTool || len(list(msg["tool_calls"])) > 0) {
					changed = normalizeChatReasoning(msg) || changed
				}
				afterTool = false
			}
		}
	case Messages:
		deepseek := strings.Contains(host, "deepseek") || strings.Contains(strings.ToLower(model), "deepseek")
		if deepseek && host != "api.anthropic.com" && !claudeModel.MatchString(model) {
			changed = normalizeThinking(list(in["messages"])) || changed
		}
	}
	if !changed {
		return body, nil
	}
	return json.Marshal(in)
}

func normalizeTools(to string, tools []any) bool {
	changed := false
	for _, v := range tools {
		tool := obj(v)
		var schema object
		switch to {
		case Chat:
			if tool["type"] == "function" {
				schema = obj(obj(tool["function"])["parameters"])
			}
		case Messages:
			if tool["type"] == nil || tool["type"] == "custom" {
				schema = obj(tool["input_schema"])
			}
		case Responses:
			if tool["type"] == "function" {
				schema = obj(tool["parameters"])
			}
			if tool["type"] == "namespace" {
				changed = normalizeTools(to, list(tool["tools"])) || changed
			}
		case Gemini:
			for _, decl := range list(tool["functionDeclarations"]) {
				changed = normalizeSchema(obj(obj(decl)["parameters"]), true) || changed
				changed = normalizeSchema(obj(obj(decl)["parametersJsonSchema"]), false) || changed
			}
		}
		changed = normalizeSchema(schema, false) || changed
	}
	return changed
}

// Only visit schema-valued keywords. Examples, defaults and enum values are
// data even if they happen to contain a property called "type".
func normalizeSchema(schema object, gemini bool) bool {
	if schema == nil || legacyDialect.MatchString(str(schema["$schema"])) {
		return false
	}
	changed := false
	for key, value := range schema {
		switch key {
		case "properties", "patternProperties", "$defs", "definitions", "dependentSchemas", "dependencies":
			for _, v := range obj(value) {
				changed = normalizeSchema(obj(v), gemini) || changed
			}
		case "allOf", "anyOf", "oneOf", "prefixItems", "items":
			for _, v := range list(value) {
				changed = normalizeSchema(obj(v), gemini) || changed
			}
			if key == "items" {
				changed = normalizeSchema(obj(value), gemini) || changed
			}
		case "additionalProperties", "additionalItems", "unevaluatedProperties", "unevaluatedItems", "contains", "propertyNames", "not", "if", "then", "else", "contentSchema":
			changed = normalizeSchema(obj(value), gemini) || changed
		}
	}
	kind, isTyped := schema["type"]
	isObject := func(value any) bool { return value == "object" || gemini && value == "OBJECT" }
	objectSchema := isObject(kind) || slices.ContainsFunc(list(kind), isObject)
	if !isTyped {
		objectSchema = hasAnyKey(schema, "properties", "patternProperties", "additionalProperties", "unevaluatedProperties", "required", "minProperties", "maxProperties", "propertyNames", "dependencies", "dependentRequired", "dependentSchemas")
	}
	if objectSchema && schema["required"] == nil {
		schema["required"] = []string{}
		return true
	}
	return changed
}
func normalizeChatReasoning(msg object) bool {
	_, hadAlias := msg["reasoning"]
	value := first(str(msg["reasoning"]), str(msg["thought"]))
	delete(msg, "reasoning")
	if _, ok := msg["reasoning_content"].(string); ok {
		return hadAlias
	}
	if value == "" {
		var details strings.Builder
		for _, v := range list(msg["reasoning_details"]) {
			details.WriteString(first(str(obj(v)["text"]), str(obj(v)["summary"])))
		}
		value = details.String()
	}
	if value == "" {
		var thoughts []string
		extract := func(block object, key string) {
			text := str(block[key])
			matches := thinkTags.FindAllStringSubmatch(text, -1)
			if len(matches) == 0 {
				return
			}
			for _, match := range matches {
				thoughts = append(thoughts, strings.TrimSpace(match[1]))
			}
			block[key] = strings.TrimSpace(thinkTags.ReplaceAllString(text, ""))
		}
		extract(msg, "content")
		for _, v := range list(msg["content"]) {
			extract(obj(v), "text")
		}
		value = strings.TrimSpace(strings.Join(thoughts, "\n"))
	}
	msg["reasoning_content"] = first(value, " ")
	return true
}

func normalizeThinking(messages []any) bool {
	afterTool, changed := false, false
	for _, v := range messages {
		message := obj(v)
		content := list(message["content"])
		if message["role"] != "assistant" {
			afterTool = message["role"] == "user" && len(content) > 0 && !slices.ContainsFunc(content, func(v any) bool { return obj(v)["type"] != "tool_result" })
			continue
		}
		needsThinking := afterTool
		afterTool = false
		if content == nil {
			continue
		}
		hasThinking := false
		blocks := make([]any, 0, len(content))
		for _, block := range content {
			switch obj(block)["type"] {
			case "thinking":
				hasThinking = true
			case "tool_use":
				needsThinking = true
			case "redacted_thinking":
				needsThinking = true
				continue
			}
			blocks = append(blocks, block)
		}
		edited := len(blocks) != len(content)
		if needsThinking && !hasThinking {
			placeholder := object{"type": "thinking", "thinking": " ", "signature": ""}
			blocks = append([]any{placeholder}, blocks...)
			edited = true
		}
		if edited {
			message["content"] = blocks
			changed = true
		}
	}
	return changed
}
