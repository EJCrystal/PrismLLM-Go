package gateway

import (
	"bytes"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const tagBody = `[a-zA-Z][a-zA-Z0-9_]{0,23}_[a-zA-Z2-7]{8}`

var fullRedactionTag = regexp.MustCompile(`\{\{\s*` + tagBody + `\s*\}\}`)
var anyRedactionTag = regexp.MustCompile(fullRedactionTag.String() + `|\b` + tagBody + `\b`)
var redactionMedia = regexp.MustCompile(`(?i)^data:(?:(?:image|audio|video|font)/[A-Za-z0-9.+-]+|application/(?:pdf|zip|octet-stream|msword|vnd\.[A-Za-z0-9.+-]+|x-[A-Za-z0-9.+-]+))(?:;[A-Za-z0-9=._-]+)*,`)
var redactionDefinitions = strings.Fields("tools tool_choice functions function_call toolConfig tool_config response_format text reasoning include output_format output_config generationConfig generation_config stream_options client_metadata")
var redactionKept = strings.Fields("signature encrypted_content data thoughtSignature thought_signature model type role name namespace server_label server_name prompt_cache_key media_type mime_type mimeType url image_url reasoning_effort effort stop_reason finish_reason status object event")
var redactionResponseKept = strings.Fields("obfuscation sequence_number created_at created service_tier logprobs")

func (d *redaction) restoreText(text string, escaped bool) string {
	if len(d.bindings) == 0 || !strings.Contains(text, "_") {
		return text
	}
	var b strings.Builder
	start := 0
	for _, span := range anyRedactionTag.FindAllStringIndex(text, -1) {
		raw := text[span[0]:span[1]]
		if raw[0] != '{' && (span[0] > 0 && strings.ContainsAny(text[span[0]-1:span[0]], "{}") || span[1] < len(text) && text[span[1]] == '}') {
			continue
		}
		body := strings.Trim(raw, "{} \n\t\r")
		split := len(body) - 8
		tag := "{{" + strings.ToUpper(body[:split]) + strings.ToLower(body[split:]) + "}}"
		value, ok := d.bindings[tag]
		if !ok {
			if d.preview && raw[0] == '{' {
				d.unrecovered[tag] = true
			}
			continue
		}
		if escaped {
			encoded, _ := json.Marshal(value)
			value = string(encoded[1 : len(encoded)-1])
		}
		b.WriteString(text[start:span[0]])
		b.WriteString(value)
		start = span[1]
		d.restored[tag] = true
		for _, left := range fullRedactionTag.FindAllString(value, -1) {
			if _, ok := d.bindings[left]; ok {
				d.unrecovered[left] = true
			}
		}
	}
	if start == 0 {
		return text
	}
	b.WriteString(text[start:])
	return b.String()
}

func redactionSensitiveKey(key string) string {
	key = strings.ToLower(key)
	if strings.HasSuffix(key, "_tokens") || strings.HasSuffix(key, "_count") || key == "tokenizer" || key == "token_type" {
		return ""
	}
	if strings.Contains(key, "pass") || strings.Contains(key, "pwd") {
		return "PASSWORD"
	}
	if key == "authorization" || key == "cookie" {
		return "SECRET"
	}
	for _, marker := range []string{"secret", "token", "api_key", "apikey", "access_key", "private_key", "credential"} {
		if strings.Contains(key, marker) {
			return "SECRET"
		}
	}
	return ""
}

func redactionSealed(obj fields, kind string) bool {
	for _, k := range []string{"signature", "encrypted_content", "thoughtSignature", "thought_signature"} {
		if v, _ := obj[k].(string); strings.TrimSpace(v) != "" {
			return kind == "thinking" || kind == "reasoning" || strings.HasPrefix(kind, "reasoning.") || obj["thoughtSignature"] != nil || obj["thought_signature"] != nil
		}
	}
	return false
}

func redactionToolArgs(kind, parent, key string) bool {
	switch parent {
	case "function", "functionCall", "function_call":
		return key == "arguments" || key == "args"
	case "functionResponse", "function_response":
		return key == "response"
	}
	if strings.HasSuffix(kind, "tool_use") {
		return key == "input"
	}
	return strings.HasSuffix(kind, "_call") && slices.Contains([]string{"arguments", "input", "action", "operation"}, key)
}

type redactionPath struct {
	key, forced string
	defs, args  bool
	depth       int
	stream      *redactionFrame
	streamKey   string
}

func (p redactionPath) keep(text string, restore bool) bool {
	key := p.key
	if (key == "data" || key == "file_data" || key == "image_url") && redactionMedia.MatchString(text) {
		return true
	}
	if p.defs && !restore {
		return key != "description"
	}
	if p.args || p.forced != "" {
		return false
	}
	return key == "id" || key == "ids" || strings.HasSuffix(key, "_id") || strings.HasSuffix(key, "_ids") || strings.HasSuffix(key, "Id") || strings.HasSuffix(key, "Ids") || slices.Contains(redactionKept, key) || restore && slices.Contains(redactionResponseKept, key)
}

func (d *redaction) walk(value any, p redactionPath, restore bool) any {
	switch v := value.(type) {
	case fields:
		kind, _ := v["type"].(string)
		kind = strings.ToLower(kind)
		if redactionSealed(v, kind) {
			return v
		}
		if p.stream != nil {
			for _, id := range []string{"index", "item_id", "output_index", "content_index", "call_id"} {
				if val, ok := v[id]; ok {
					data, _ := json.Marshal(val)
					p.streamKey += "/" + id + "=" + string(data)
				}
			}
		}
		for key, child := range v {
			next := p
			next.key = key
			next.depth++
			if p.stream != nil {
				next.streamKey += "/" + strconv.Quote(key)
			}
			_, obj := child.(fields)
			next.defs = p.defs || p.depth == 0 && slices.Contains(redactionDefinitions, key) && (key != "text" || obj) || (kind == "additional_tools" || kind == "tool_search_output") && key == "tools"
			next.args = p.args || redactionToolArgs(kind, p.key, key)
			if !restore && !next.defs && d.cfg.Secrets && next.forced == "" && !obj {
				next.forced = redactionSensitiveKey(key)
			}
			v[key] = d.walk(child, next, restore)
		}
	case []any:
		p.depth++
		for i, child := range v {
			next := p
			if p.stream != nil {
				next.streamKey += "/" + strconv.Itoa(i)
			}
			v[i] = d.walk(child, next, restore)
		}
	case string:
		if p.keep(v, restore) {
			return v
		}
		jsonText := p.key == "arguments" || p.key == "partial_json"
		if restore && p.stream != nil {
			return p.stream.restore(d, v, p.streamKey, jsonText)
		}
		// Arguments can contain a second JSON document encoded as a string.
		if (restore && jsonText || !restore && p.args) && p.depth < 64 {
			trimmed := strings.TrimSpace(v)
			if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
				if nested, ok := redactionJSON([]byte(trimmed)); ok {
					p.depth++
					p.args = true
					data, err := json.Marshal(d.walk(nested, p, restore))
					if err == nil {
						return string(data)
					}
				}
			}
		}
		if restore {
			return d.restoreText(v, jsonText)
		}
		return d.maskText(v, p.forced)
	}
	return value
}

func redactionJSON(data []byte) (any, bool) {
	var obj any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if !json.Valid(data) || dec.Decode(&obj) != nil {
		return nil, false
	}
	return obj, true
}

func (d *redaction) restoreJSON(body []byte) []byte {
	if d == nil || len(d.bindings) == 0 {
		return body
	}
	obj, ok := redactionJSON(body)
	if !ok {
		return body
	}
	if root, ok := obj.(fields); ok && root["error"] != nil {
		return body
	}
	restored, err := json.Marshal(d.walk(obj, redactionPath{}, true))
	if err != nil {
		return body
	}
	return restored
}
