package detection

import (
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
)

// Probe carries the limits and request policy for a single upstream sample.
type Probe struct {
	Target
	Prompt     string
	TokenLimit int
	Timeout    time.Duration
	Isolated   bool
	// Transport is set only by connectivity checks; other samples keep managed settings.
	Transport string
}

// Body constructs the protocol request before channel overrides are applied.
func (p Probe) Body() fields {
	prompt, budget := p.Prompt, p.TokenLimit
	switch p.Protocol {
	case protocol.Responses:
		if budget == 1 {
			return fields{"model": p.Model, "input": prompt, "max_output_tokens": budget, "stream": false}
		}
		return fields{"model": p.Model, "input": []fields{{"type": "message", "role": "user", "content": []fields{{"type": "input_text", "text": prompt}}}},
			"max_output_tokens": budget, "stream": true, "store": false}
	case protocol.Gemini:
		return fields{"contents": []fields{{"role": "user", "parts": []fields{{"text": prompt}}}}, "generationConfig": fields{"maxOutputTokens": budget}}
	default:
		return fields{"model": p.Model, "messages": []fields{{"role": "user", "content": prompt}}, "max_tokens": budget, "stream": false}
	}
}

func copyTestSettings(dest, source fields, keys ...string) {
	for _, key := range keys {
		switch source[key].(type) {
		case float64, string, bool:
			dest[key] = source[key]
		}
	}
}

// Question and fingerprint prompts must remain independent of the configured
// conversation, external tools and system prompt. Keep only decoding settings.
func isolatedCheck(original, overridden fields, p string) fields {
	switch p {
	case protocol.Chat:
		copyTestSettings(original, overridden, "temperature", "top_p", "seed", "presence_penalty", "frequency_penalty", "reasoning_effort", "max_tokens", "max_completion_tokens")
	case protocol.Responses:
		copyTestSettings(original, overridden, "temperature", "top_p", "max_output_tokens", "prompt_cache_key")
		if v, ok := overridden["reasoning"].(fields); ok {
			dst := fields{}
			copyTestSettings(dst, v, "effort", "summary")
			original["reasoning"] = dst
		}
	case protocol.Messages:
		copyTestSettings(original, overridden, "temperature", "top_p", "top_k", "max_tokens")
		if v, ok := overridden["thinking"].(fields); ok {
			dst := fields{}
			copyTestSettings(dst, v, "type", "budget_tokens")
			original["thinking"] = dst
		}
	case protocol.Gemini:
		if v, ok := overridden["generationConfig"].(fields); ok {
			copyTestSettings(original["generationConfig"].(fields), v, "temperature", "topP", "topK", "maxOutputTokens", "seed")
		}
	}
	return original
}

func capTestTokens(body fields, p string, limit int) {
	field := "max_tokens"
	switch p {
	case protocol.Chat:
		if body["max_completion_tokens"] != nil {
			field = "max_completion_tokens"
			delete(body, "max_tokens")
		}
	case protocol.Responses:
		field = "max_output_tokens"
	case protocol.Gemini:
		config, _ := body["generationConfig"].(fields)
		if config == nil {
			config = fields{}
			body["generationConfig"] = config
		}
		body, field = config, "maxOutputTokens"
	}
	if v, ok := body[field].(float64); ok {
		limit = min(limit, max(1, int(v)))
	}
	body[field] = limit
}

// ApplySettings restricts isolated samples to decoding settings, and always
// enforces the test's output budget after applying channel overrides.
func (p Probe) ApplySettings(original, overridden fields) fields {
	if p.Isolated {
		overridden = isolatedCheck(original, overridden, p.Protocol)
	}
	capTestTokens(overridden, p.Protocol, p.TokenLimit)
	return overridden
}
