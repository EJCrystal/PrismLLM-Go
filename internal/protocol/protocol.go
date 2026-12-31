// Package protocol translates requests, responses and streaming payloads independently
// of transport, retries and routing. Model names always refer to the destination.
package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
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
type Usage struct {
	Input, Output, Cached, CacheWrite, Reasoning, Total int64
	Fields                                              UsageFields `json:"fields,omitempty"`
}

// UsageFields identifies the token counts known from an upstream response.
type UsageFields uint8

const (
	UsageInput UsageFields = 1 << iota
	UsageOutput
	UsageCached
	UsageCacheWrite
	UsageReasoning
	UsageTotal
)

// ParseUsage reads a decoded upstream JSON object. Use json.Decoder.UseNumber
// when decoding the object to preserve integer token counts.
func ParseUsage(protocol string, event map[string]any) Usage {
	partial := event["type"] == "message_start" || event["type"] == "message_delta"
	return eventUsage(protocol, event).parse(protocol, partial)
}

type usageFields map[string]any

func eventUsage(protocol string, event object) usageFields {
	u := obj(event["usage"])
	switch protocol {
	case Gemini:
		u = obj(event["usageMetadata"])
	case Responses:
		if nested := obj(obj(event["response"])["usage"]); nested != nil {
			u = nested
		}
	case Messages:
		if nested := obj(obj(event["message"])["usage"]); nested != nil {
			u = nested
		}
	}
	return u
}

// UsageObserver merges cumulative usage across events in one upstream turn.
// The zero value is ready to use.
type UsageObserver struct {
	usage Usage
}

// Observe reads an upstream event and returns the latest cumulative counts.
func (o *UsageObserver) Observe(protocol string, event map[string]any) Usage {
	reported := eventUsage(protocol, event).parse(protocol, true)
	if reported.Fields&UsageInput != 0 {
		o.usage.Input = reported.Input
	}
	if reported.Fields&UsageOutput != 0 {
		o.usage.Output = reported.Output
	}
	if reported.Fields&UsageCached != 0 {
		o.usage.Cached = reported.Cached
	}
	if reported.Fields&UsageCacheWrite != 0 {
		o.usage.CacheWrite = reported.CacheWrite
	}
	if reported.Fields&UsageReasoning != 0 {
		o.usage.Reasoning = reported.Reasoning
	}
	if reported.Fields&UsageTotal != 0 {
		o.usage.Total = reported.Total
	}
	o.usage.Fields |= reported.Fields
	if o.usage.Fields&UsageTotal == 0 {
		o.usage.Total = o.usage.Input + o.usage.Output
	}
	return o.usage
}

func (fields usageFields) parse(protocol string, stream bool) Usage {
	var usage Usage
	switch protocol {
	case Gemini:
		usage.Input = usage.read(UsageInput, fields["promptTokenCount"])
		usage.Reasoning = usage.read(UsageReasoning, fields["thoughtsTokenCount"])
		usage.Output = usage.read(UsageOutput, fields["candidatesTokenCount"]) + usage.Reasoning
		if usage.Fields&UsageReasoning != 0 {
			usage.Fields |= UsageOutput
		}
		usage.Cached = usage.read(UsageCached, fields["cachedContentTokenCount"])
		usage.Total = usage.read(UsageTotal, fields["totalTokenCount"])
	case Messages:
		usage.Cached = usage.read(UsageCached, fields["cache_read_input_tokens"])
		usage.CacheWrite = usage.read(UsageCacheWrite, fields["cache_creation_input_tokens"])
		usage.Input = usage.read(UsageInput, fields["input_tokens"]) + usage.Cached + usage.CacheWrite
		if usage.Fields&(UsageCached|UsageCacheWrite) != 0 {
			usage.Fields |= UsageInput
		}
		usage.Output = usage.read(UsageOutput, fields["output_tokens"])
		details := obj(fields["output_tokens_details"])
		usage.Reasoning = usage.read(UsageReasoning, details["reasoning_tokens"], details["thinking_tokens"], fields["reasoning_tokens"], fields["thinking_tokens"])
		usage.Total = usage.read(UsageTotal, fields["total_tokens"])
	default:
		in, out := "input_tokens", "output_tokens"
		if protocol == Chat {
			in, out = "prompt_tokens", "completion_tokens"
		}
		usage.Input = usage.read(UsageInput, fields[in])
		usage.Output = usage.read(UsageOutput, fields[out])
		usage.Total = usage.read(UsageTotal, fields["total_tokens"])
		details := obj(fields[in+"_details"])
		usage.Cached = usage.read(UsageCached, details["cached_tokens"], fields["prompt_cache_hit_tokens"])
		usage.CacheWrite = usage.read(UsageCacheWrite, details["cache_write_tokens"], details["cache_creation_tokens"], fields["cache_creation_input_tokens"])
		usage.Reasoning = usage.read(UsageReasoning, obj(fields[out+"_details"])["reasoning_tokens"], obj(fields["completion_tokens_details"])["reasoning_tokens"], fields["reasoning_tokens"])
	}
	if usage.Fields&UsageTotal == 0 {
		usage.Total = usage.Input + usage.Output
		if protocol == Messages && !stream && usage.Fields&(UsageInput|UsageOutput) == UsageInput|UsageOutput {
			usage.Fields |= UsageTotal
		}
	}
	return usage
}

func (u *Usage) read(field UsageFields, values ...any) int64 {
	for _, value := range values {
		if n, ok := usageNumber(value); ok {
			u.Fields |= field
			return n
		}
	}
	return 0
}

func usageNumber(value any) (int64, bool) {
	var raw string
	switch value := value.(type) {
	case json.Number:
		raw = value.String()
	case string:
		raw = value
	default:
		return 0, false
	}
	n, err := strconv.ParseInt(raw, 10, 64)
	return n, err == nil
}

// ResponsesUsage returns the token breakdown for a Responses API response.
func (u Usage) ResponsesUsage() map[string]any {
	if u.Total == 0 && u.Fields&UsageTotal == 0 {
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
		if u.Cached > 0 || u.Fields&UsageCached != 0 {
			details["cached_tokens"] = u.Cached
		}
		if u.CacheWrite > 0 || u.Fields&UsageCacheWrite != 0 {
			details["cache_write_tokens"] = u.CacheWrite
		}
		if len(details) > 0 {
			result[in+"_details"] = details
		}
		if u.Reasoning > 0 || u.Fields&UsageReasoning != 0 {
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
