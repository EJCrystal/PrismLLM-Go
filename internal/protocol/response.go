package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

type reason string

const (
	stop      reason = "stop"
	length    reason = "length"
	toolCalls reason = "tool_calls"
	filtered  reason = "content_filter"
)

func finishReason(raw string) reason {
	switch raw {
	case "":
		return ""
	case "max_tokens", "max_output_tokens", "MAX_TOKENS", "length":
		return length
	case "tool_use", "function_call", "tool_calls":
		return toolCalls
	case "content_filter", "refusal", "SAFETY", "RECITATION", "BLOCKLIST", "PROHIBITED_CONTENT", "SPII", "MALFORMED_FUNCTION_CALL":
		return filtered
	default:
		return stop
	}
}
func (r reason) forMessages() string {
	switch r {
	case length:
		return "max_tokens"
	case filtered:
		return "refusal"
	case toolCalls:
		return "tool_use"
	default:
		return "end_turn"
	}
}
func (r reason) forGemini() string {
	switch r {
	case length:
		return "MAX_TOKENS"
	case filtered:
		return "SAFETY"
	default:
		return "STOP"
	}
}
func (r reason) responseStatus() string {
	if r == length || r == filtered {
		return "incomplete"
	}
	return "completed"
}
func responsesReason(in object) reason {
	if in["status"] == "incomplete" {
		if obj(in["incomplete_details"])["reason"] == "content_filter" {
			return filtered
		}
		return length
	}
	return stop
}

type completion struct {
	id, model  string
	created    int64
	finish     reason
	parts      []part
	usage      Usage
	usageKnown bool
}

func Response(from, to, model string, body []byte) ([]byte, Usage, error) {
	return Converter{}.Response(from, to, model, body)
}

// Response consumes an upstream response and emits the client's protocol. The
// usage snapshot always comes from the upstream's original payload.
func (c Converter) Response(from, to, model string, body []byte) ([]byte, Usage, error) {
	if !valid(from) || !valid(to) {
		return nil, Usage{}, unsupported("protocol")
	}
	in, err := decode(body)
	if err != nil {
		return nil, Usage{}, err
	}
	fields := usageFields{}
	usage := fields.read(from, in)
	if from == to {
		return body, usage, nil
	}
	if err := upstreamError(in); err != nil {
		return nil, usage, err
	}
	answer := completion{id: responseID(in), model: model, created: num(in["created"], in["created_at"]), usage: usage, usageKnown: len(fields) > 0}
	if answer.created == 0 {
		answer.created = time.Now().Unix()
	}
	if answer.id == "" {
		answer.id = newID()
	}
	if err := answer.parse(from, to, in); err != nil {
		return nil, usage, err
	}
	pending := []object{}
	hasCall := false
	for i, p := range answer.parts {
		if p.kind == "sealed" {
			pending = append(pending, arguments(p.text))
			continue
		}
		if p.kind == "refusal" && to == Gemini {
			answer.finish = filtered
		}
		if p.kind != "call" {
			continue
		}
		hasCall = true
		if p.id == "" {
			p.id = fmt.Sprintf("call_%s_%d", answer.id, i)
		}
		if to == Messages || to == Chat {
			if len(pending) > 0 {
				p.id = c.attach(p.id, reasoningMarker, asJSON(pending))
				pending = nil
			}
			p.id = c.attach(p.id, signatureMarker, p.signature)
		}
		answer.parts[i] = p
	}
	if answer.finish == "" {
		answer.finish = stop
	}
	if hasCall && answer.finish == stop {
		answer.finish = toolCalls
	}
	result := answer.encode(to)
	data, err := json.Marshal(result)
	return data, usage, err
}

func newID() string { return fmt.Sprintf("resp_%d", time.Now().UnixNano()) }
func responseID(in object) string {
	return first(str(obj(in["response"])["id"]), str(obj(in["message"])["id"]), str(in["responseId"]), str(in["id"]))
}
func upstreamError(in object) error {
	value := in["error"]
	if response := obj(in["response"]); response["error"] != nil {
		value = response["error"]
	}
	if value == nil && in["type"] != "error" && in["type"] != "response.failed" && in["status"] != "failed" {
		return nil
	}
	msg := first(str(obj(value)["message"]), str(value), str(in["message"]), "upstream response failed")
	if len(msg) > 2048 {
		msg = msg[:2048]
	}
	return errors.New(msg)
}
func firstObject(value any) object {
	if entries := list(value); len(entries) > 0 {
		return obj(entries[0])
	}
	return nil
}

func (a *completion) parse(from, to string, in object) error {
	switch from {
	case Chat:
		choice := firstObject(in["choices"])
		message := obj(choice["message"])
		if message == nil {
			return unsupported("choices[0].message")
		}
		a.finish = finishReason(str(choice["finish_reason"]))
		a.parts = chatParts(message)
	case Messages:
		a.finish = finishReason(str(in["stop_reason"]))
		for i, v := range list(in["content"]) {
			block := obj(v)
			switch block["type"] {
			case "text":
				a.parts = append(a.parts, part{kind: "text", text: str(block["text"])})
			case "thinking":
				a.parts = append(a.parts, part{kind: "thinking", text: str(block["thinking"])})
			case "tool_use":
				a.parts = append(a.parts, readCall(Messages, block))
			case "redacted_thinking":
				if to != Chat {
					return unsupported("redacted_thinking")
				}
			default:
				return unsupported(fmt.Sprintf("content[%d].type", i))
			}
		}
	case Responses:
		a.finish = responsesReason(in)
		for i, v := range list(in["output"]) {
			item := obj(v)
			switch item["type"] {
			case "message":
				parts, err := readSimple(item["content"])
				if err != nil {
					return err
				}
				a.parts = append(a.parts, parts...)
			case "function_call":
				a.parts = append(a.parts, readCall(Responses, item))
			case "reasoning":
				if str(item["encrypted_content"]) != "" {
					a.parts = append(a.parts, part{kind: "sealed", text: asJSON(item)})
				}
				if text := reasoningText(item, to); text != "" {
					a.parts = append(a.parts, part{kind: "thinking", text: text})
				}
			case "web_search_call":
				continue
			default:
				return unsupported(fmt.Sprintf("output[%d].type", i))
			}
		}
	case Gemini:
		if obj(in["promptFeedback"])["blockReason"] != nil {
			a.finish = filtered
			return nil
		}
		choice := firstObject(in["candidates"])
		if choice == nil {
			return unsupported("candidates")
		}
		a.finish = finishReason(str(choice["finishReason"]))
		a.parts = geminiParts(choice)
	}
	return nil
}

func reasoningText(item object, to string) string {
	keys := []string{"content", "summary"}
	if to == Chat {
		keys = []string{"summary", "content"}
	}
	for _, key := range keys {
		var text strings.Builder
		for _, value := range list(item[key]) {
			text.WriteString(str(obj(value)["text"]))
		}
		if text.Len() > 0 {
			return text.String()
		}
	}
	return ""
}
func chatParts(message object) []part {
	var parts []part
	if text := first(str(message["reasoning_content"]), str(message["reasoning"])); text != "" {
		parts = append(parts, part{kind: "thinking", text: text})
	}
	if text := str(message["content"]); text != "" {
		parts = append(parts, part{kind: "text", text: text})
	}
	for _, value := range list(message["content"]) {
		if p, err := readSimplePart(obj(value)); err == nil {
			parts = append(parts, p)
		}
	}
	if text := str(message["refusal"]); text != "" {
		parts = append(parts, part{kind: "refusal", text: text})
	}
	for i, v := range list(message["tool_calls"]) {
		call := readCall(Chat, obj(v))
		call.index = int64(i)
		if obj(v)["index"] != nil {
			call.index = num(obj(v)["index"])
		}
		parts = append(parts, call)
	}
	return parts
}
func geminiParts(choice object) []part {
	var parts []part
	for _, v := range list(obj(choice["content"])["parts"]) {
		block := obj(v)
		if block["functionCall"] != nil {
			parts = append(parts, readCall(Gemini, block))
			continue
		}
		text := str(block["text"])
		signature := str(block["thoughtSignature"])
		if block["thought"] == true {
			parts = append(parts, part{kind: "thinking", text: text, signature: signature})
			continue
		}
		if text != "" {
			parts = append(parts, part{kind: "text", text: text})
		}
		if signature != "" {
			parts = append(parts, part{kind: "thinking", signature: signature})
		}
	}
	return parts
}

func (a *completion) encode(to string) object {
	var out object
	switch to {
	case Chat:
		message := object{"role": "assistant", "content": nil}
		var calls []object
		var text, reasoning, refusals []string
		for _, p := range a.parts {
			switch p.kind {
			case "call":
				calls = append(calls, p.block(Chat, "assistant"))
			case "thinking":
				if p.text != "" {
					reasoning = append(reasoning, p.text)
				}
			case "text":
				text = append(text, p.text)
			case "refusal":
				refusals = append(refusals, p.text)
			}
		}
		if len(calls) > 0 {
			message["tool_calls"] = calls
		}
		if len(text) > 0 {
			message["content"] = strings.Join(text, "\n")
		}
		if len(reasoning) > 0 {
			message["reasoning_content"] = strings.Join(reasoning, "\n")
		}
		if len(refusals) > 0 {
			message["refusal"] = strings.Join(refusals, "\n")
		}
		out = object{"id": a.id, "model": a.model, "created": a.created, "object": "chat.completion", "choices": []object{{"index": 0, "message": message, "finish_reason": a.finish}}}
	case Messages, Gemini:
		blocks := []object{}
		for _, p := range a.parts {
			if p.kind != "sealed" {
				blocks = append(blocks, p.block(to, "assistant"))
			}
		}
		if to == Gemini {
			return a.geminiChunk(blocks, a.finish)
		}
		out = object{"id": a.id, "model": a.model, "type": "message", "role": "assistant", "content": blocks, "stop_reason": a.finish.forMessages(), "stop_sequence": nil}
	case Responses:
		items := []object{}
		status := a.finish.responseStatus()
		for _, p := range a.parts {
			if p.kind == "sealed" {
				continue
			}
			item := responseItem(a.id, len(items), p, status)
			items = append(items, item)
		}
		return a.responsesEnvelope(status, items)
	}
	if a.usageKnown {
		out["usage"] = a.usage.encode(to)
	}
	return out
}

func (a *completion) geminiChunk(parts []object, finish reason) object {
	candidate := object{"index": 0, "content": object{"role": "model", "parts": parts}}
	out := object{"responseId": a.id, "modelVersion": a.model, "candidates": []object{candidate}}
	if finish != "" {
		candidate["finishReason"] = finish.forGemini()
		if a.usageKnown {
			out["usageMetadata"] = a.usage.encode(Gemini)
		}
	}
	return out
}
func (a *completion) responsesEnvelope(status string, output []object) object {
	out := object{"id": a.id, "model": a.model, "status": status, "created_at": a.created, "object": "response", "output": output}
	if status == "incomplete" {
		why := "max_output_tokens"
		if a.finish == filtered {
			why = "content_filter"
		}
		out["incomplete_details"] = object{"reason": why}
	}
	if status != "in_progress" && a.usageKnown {
		out["usage"] = a.usage.encode(Responses)
	}
	return out
}
func responsePart(p part) object {
	switch p.kind {
	case "thinking":
		return object{"type": "summary_text", "text": p.text}
	case "refusal":
		return object{"type": "refusal", "refusal": p.text}
	default:
		return object{"type": "output_text", "text": p.text, "annotations": []string{}, "logprobs": []string{}}
	}
}
func responseItem(id string, index int, p part, status string) object {
	suffix := fmt.Sprintf("%s_%d", id, index)
	content := []object{}
	if status != "in_progress" {
		content = append(content, responsePart(p))
	}
	switch p.kind {
	case "call":
		args := p.args
		if status != "in_progress" {
			args = first(args, "{}")
		}
		return object{"type": "function_call", "id": "fc_" + suffix, "call_id": p.id, "name": p.name, "arguments": args, "status": status}
	case "thinking":
		return object{"type": "reasoning", "id": "rs_" + suffix, "summary": content, "status": status}
	default:
		return object{"type": "message", "id": "msg_" + suffix, "role": "assistant", "content": content, "status": status}
	}
}
