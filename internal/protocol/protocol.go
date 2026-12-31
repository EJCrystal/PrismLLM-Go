// Package protocol translates requests, responses and streaming payloads independently
// of transport, retries and routing. Model names always refer to the destination.
package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
)

const (
	Chat      = "chat_completions"
	Responses = "responses"
	Messages  = "messages"
	Gemini    = "gemini"
)

func valid(protocol string) bool {
	return protocol == Chat || protocol == Responses || protocol == Messages || protocol == Gemini
}

type object = map[string]any

func obj(value any) object { v, _ := value.(object); return v }
func list(value any) []any { v, _ := value.([]any); return v }
func str(value any) string { v, _ := value.(string); return v }
func first(values ...string) string {
	for _, v := range values {
		if v != "" {
			return v
		}
	}
	return ""
}
func num(values ...any) int64 {
	for _, v := range values {
		if n, ok := v.(json.Number); ok {
			if x, err := n.Int64(); err == nil {
				return x
			}
		}
	}
	return 0
}
func put(m object, key string, v any) {
	if v != nil {
		m[key] = v
	}
}
func decode(body []byte) (object, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var result object
	if err := dec.Decode(&result); err != nil || result == nil || dec.Decode(new(any)) != io.EOF {
		return nil, errors.New("expected a single JSON object")
	}
	return result, nil
}
func asJSON(value any) string { data, _ := json.Marshal(value); return string(data) }
func arguments(value string) object {
	if args, err := decode([]byte(value)); err == nil {
		return args
	}
	return object{}
}
func unsupported(path string) error {
	return fmt.Errorf("unsupported or invalid protocol field: %s", path)
}

// Usage normalizes Anthropic cache tokens into Input and Gemini thoughts into
// Output. Cached, CacheWrite and Reasoning are subsets, not additional usage.
type Usage struct{ Input, Output, Cached, CacheWrite, Reasoning, Total int64 }

// Streaming metadata can arrive in several frames. Merge the raw fields first
// so a late cumulative count replaces the initial value without double billing.
type usageFields map[string]any

func (fields usageFields) read(protocol string, event object) Usage {
	u := obj(event["usage"])
	switch protocol {
	case Gemini:
		u = obj(event["usageMetadata"])
	case Responses:
		if response := obj(event["response"]); response != nil {
			u = obj(response["usage"])
		}
	case Messages:
		if message := obj(event["message"]); message != nil {
			u = obj(message["usage"])
		}
	}
	maps.Copy(fields, u)
	var usage Usage
	switch protocol {
	case Gemini:
		usage.Input = num(fields["promptTokenCount"])
		usage.Reasoning = num(fields["thoughtsTokenCount"])
		usage.Output = num(fields["candidatesTokenCount"]) + usage.Reasoning
		usage.Cached = num(fields["cachedContentTokenCount"])
		usage.Total = num(fields["totalTokenCount"])
	case Messages:
		usage.Cached = num(fields["cache_read_input_tokens"])
		usage.CacheWrite = num(fields["cache_creation_input_tokens"])
		usage.Input = num(fields["input_tokens"]) + usage.Cached + usage.CacheWrite
		usage.Output = num(fields["output_tokens"])
		details := obj(fields["output_tokens_details"])
		usage.Reasoning = num(details["reasoning_tokens"], details["thinking_tokens"], fields["reasoning_tokens"], fields["thinking_tokens"])
		usage.Total = num(fields["total_tokens"])
	default:
		in, out := "input_tokens", "output_tokens"
		if protocol == Chat {
			in, out = "prompt_tokens", "completion_tokens"
		}
		usage.Input = num(fields[in])
		usage.Output = num(fields[out])
		usage.Total = num(fields["total_tokens"])
		details := obj(fields[in+"_details"])
		usage.Cached = num(details["cached_tokens"], fields["prompt_cache_hit_tokens"])
		usage.CacheWrite = num(details["cache_write_tokens"], details["cache_creation_tokens"], fields["cache_creation_input_tokens"])
		usage.Reasoning = num(obj(fields[out+"_details"])["reasoning_tokens"], obj(fields["completion_tokens_details"])["reasoning_tokens"], fields["reasoning_tokens"])
	}
	if usage.Total == 0 {
		usage.Total = usage.Input + usage.Output
	}
	return usage
}

// ResponsesUsage returns the token breakdown for a Responses API response.
func (u Usage) ResponsesUsage() map[string]any {
	if u.Total == 0 {
		u.Total = u.Input + u.Output
	}
	return u.encode(Responses)
}

func (u Usage) encode(to string) object {
	switch to {
	case Messages:
		result := object{"input_tokens": max(0, u.Input-u.Cached-u.CacheWrite), "output_tokens": u.Output}
		if u.Cached > 0 {
			result["cache_read_input_tokens"] = u.Cached
		}
		if u.CacheWrite > 0 {
			result["cache_creation_input_tokens"] = u.CacheWrite
		}
		return result
	case Gemini:
		result := object{"promptTokenCount": u.Input, "candidatesTokenCount": max(0, u.Output-u.Reasoning), "totalTokenCount": u.Total}
		if u.Cached > 0 {
			result["cachedContentTokenCount"] = u.Cached
		}
		if u.Reasoning > 0 {
			result["thoughtsTokenCount"] = u.Reasoning
		}
		return result
	default:
		in, out := "input_tokens", "output_tokens"
		if to == Chat {
			in, out = "prompt_tokens", "completion_tokens"
		}
		result := object{in: u.Input, out: u.Output, "total_tokens": u.Total}
		details := object{}
		if u.Cached > 0 {
			details["cached_tokens"] = u.Cached
		}
		if u.CacheWrite > 0 {
			details["cache_write_tokens"] = u.CacheWrite
		}
		if len(details) > 0 {
			result[in+"_details"] = details
		}
		if u.Reasoning > 0 {
			result[out+"_details"] = object{"reasoning_tokens": u.Reasoning}
		}
		return result
	}
}

var shapeWords = regexp.MustCompile(`(?i)failed to deserialize|unknown (item |content |input )?(type|variant|field|parameter)|unknown_parameter|unrecognized (request argument|field|parameter)|extra (inputs|fields) are not permitted|additional properties are not allowed|schema exceeds the maximum (nesting )?depth|schema[^"]{0,60}\bnesting depth\b|function_declarations\[\d+\]\.parameters\b|schema specified other fields alongside any_?of|upstream request failed|(content\[\]\.thinking|reasoning_content)\x60? in the thinking mode must be passed back|\breasoning_content\b[\s'"\x60]{0,4}(is (missing|required)|must be (passed|provided|included))|\b(missing|required) (parameter|field)\b:?\s*['"\x60\\]*reasoning_content\b|\bdeveloper\b[^"]{0,60}\bis not one of\b`)
var quotaWords = regexp.MustCompile(`(?i)\binsufficient_quota\b|\binsufficient_balance\b|\bquota\s+(exceeded|exhausted|limit reached)\b|\bquota_(exceeded|exhausted)\b|\bcredit[\s_-]?balance(_exhausted)?\b|\bout of (quota|credit)\b|\bbilling\b|余额不足|余额不够|额度不足|额度用尽|欠费|请充值`)

// ShapeRefusal identifies incompatibilities for which a different channel may work.
func ShapeRefusal(status int, body []byte) bool {
	return status == 422 || status == 400 && shapeWords.Match(body) && !quotaWords.Match(body)
}
