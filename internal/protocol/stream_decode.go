package protocol

import (
	"bytes"
	"errors"
	"fmt"
	"maps"
	"strings"
)

type streamDelta struct {
	start         bool
	boundary      bool
	firstToken    bool
	parts         []part
	responses     object
	chatError     object
	providerError object
}

type streamDecoder struct {
	Converter
	from, to, id            string
	usageObserver           UsageObserver
	usage                   Usage
	wireUsage               Usage
	wireUsageFields         usageFields
	outcome                 ResponsesOutcome
	finish                  reason
	done, toolSeen, refused bool
	nextCall                int64
	seen, args              map[int64]bool
	sealed                  []object
	sealedBytes             int
}

func (d *streamDecoder) decodeEvent(data []byte, event string) (streamDelta, error) {
	var delta streamDelta
	if bytes.Equal(data, []byte("[DONE]")) {
		d.done = true
		if d.finish == "" {
			d.finish = stop
		}
		return delta, nil
	}
	in, err := decode(data)
	if err != nil {
		if d.from == d.to {
			return delta, nil
		}
		return delta, errors.New("invalid upstream SSE JSON event")
	}
	if strings.TrimSpace(str(in["type"])) == "" && event != "" {
		in["type"] = event
	}
	d.usage = d.usageObserver.Observe(d.from, in)
	d.wireUsage = d.usage
	if d.wireUsageFields != nil {
		// Messages and Gemini translate split raw counters as one usage object.
		maps.Copy(d.wireUsageFields, eventUsage(d.from, in))
		d.wireUsage = d.wireUsageFields.parse(d.from, true)
	}
	if d.from == Responses {
		d.outcome = ResponsesTerminal(in, true)
		if d.outcome.Code == "responses_cancelled" || d.outcome.Code == "responses_failed" {
			message := "upstream response did not complete"
			if err := upstreamError(in); err != nil {
				message = err.Error()
			}
			delta.responses, delta.firstToken = in, true
			return delta, &StreamError{Code: d.outcome.Code, Message: message}
		}
	}
	if err := upstreamError(in); err != nil {
		code := d.from + "_failed"
		if d.from == Messages || d.from == Gemini {
			delta.providerError = in
		}
		if d.from == Chat {
			code = "chat_failed"
			if in["error"] != nil {
				delta.chatError, delta.firstToken = in, true
			}
		}
		return delta, &StreamError{Code: code, Message: err.Error()}
	}
	d.id = first(d.id, responseID(in))
	switch d.from {
	case Chat:
		delta.firstToken = true
		choice := firstObject(in["choices"])
		message := obj(choice["delta"])
		if message == nil {
			message = obj(choice["message"])
		}
		delta.start = message["role"] != nil
		delta.parts = chatParts(message)
		if finish := finishReason(str(choice["finish_reason"])); finish != "" {
			d.finish = finish
		}
	case Messages:
		delta = d.messages(in)
		delta.firstToken = in["type"] == "content_block_start" || in["type"] == "content_block_delta"
	case Responses:
		if len(d.sealed) > 0 && d.sealedBytes+len(data) > maxStreamState {
			return delta, ErrEventTooLarge
		}
		delta = d.responses(in)
		delta.responses = in
		delta.firstToken = d.outcome.Terminal || strings.HasSuffix(str(in["type"]), ".delta")
	case Gemini:
		if obj(in["promptFeedback"])["blockReason"] != nil {
			d.done = true
			d.finish = filtered
			break
		}
		choice := firstObject(in["candidates"])
		for _, candidate := range list(in["candidates"]) {
			if len(list(obj(obj(candidate)["content"])["parts"])) > 0 {
				delta.firstToken = true
				break
			}
		}
		delta.parts = geminiParts(choice)
		for i := range delta.parts {
			p := &delta.parts[i]
			if p.kind != "call" {
				continue
			}
			p.index = d.nextCall
			d.nextCall++
			p.id = first(p.id, fmt.Sprintf("call_%s_%d", d.id, p.index))
		}
		if finish := finishReason(str(choice["finishReason"])); finish != "" {
			d.finish = finish
		}
	}
	for i := range delta.parts {
		p := &delta.parts[i]
		if p.kind == "refusal" {
			d.refused = true
		}
		if p.kind != "call" {
			continue
		}
		d.toolSeen = true
		if d.to == Chat || d.to == Messages {
			p.id = d.attach(p.id, signatureMarker, p.signature)
		}
	}
	if d.finish == stop && d.toolSeen {
		d.finish = toolCalls
	}
	if d.finish != "" && d.refused && d.to == Gemini {
		d.finish = filtered
	}
	return delta, nil
}

func (d *streamDecoder) messages(in object) streamDelta {
	var event streamDelta
	index := num(in["index"])
	delta := obj(in["delta"])
	switch in["type"] {
	case "message_start":
		event.start = true
	case "content_block_start":
		block := obj(in["content_block"])
		event.boundary = true
		switch block["type"] {
		case "tool_use":
			call := readCall(Messages, block)
			call.index = index
			if call.args == "{}" {
				call.args = ""
			}
			event.parts = []part{call}
		case "text":
			event.parts = []part{{kind: "text", text: str(block["text"])}}
		case "thinking":
			event.parts = []part{{kind: "thinking", text: str(block["thinking"])}}
		}
	case "content_block_delta":
		switch delta["type"] {
		case "text_delta":
			event.parts = []part{{kind: "text", text: str(delta["text"])}}
		case "thinking_delta":
			event.parts = []part{{kind: "thinking", text: str(delta["thinking"])}}
		case "input_json_delta":
			event.parts = []part{{kind: "call", index: index, args: str(delta["partial_json"])}}
		}
	case "message_delta":
		if finish := finishReason(str(delta["stop_reason"])); finish != "" {
			d.finish = finish
		}
	case "message_stop":
		d.done = true
		if d.finish == "" {
			d.finish = stop
		}
	}
	return event
}

func (d *streamDecoder) responses(in object) streamDelta {
	var event streamDelta
	index := num(in["output_index"])
	item := obj(in["item"])
	text := str(in["delta"])
	switch in["type"] {
	case "response.created":
		event.start = true
	case "response.output_item.added":
		event.boundary = true
		if item["type"] == "function_call" {
			p := d.responseCall(item, index)
			event.parts = []part{p}
			d.seen[index] = true
			d.args[index] = p.args != ""
		}
	case "response.output_text.delta":
		event.parts = []part{{kind: "text", text: text}}
		d.seen[index] = true
	case "response.refusal.delta":
		event.parts = []part{{kind: "refusal", text: text}}
		d.seen[index] = true
	case "response.reasoning_summary_text.delta", "response.reasoning_text.delta":
		event.parts = []part{{kind: "thinking", text: text}}
		d.seen[index] = true
	case "response.function_call_arguments.delta":
		event.parts = []part{{kind: "call", index: index, args: text}}
		d.seen[index] = true
		if text != "" {
			d.args[index] = true
		}
	case "response.function_call_arguments.done":
		if !d.args[index] && str(in["arguments"]) != "" {
			event.parts = []part{{kind: "call", index: index, args: str(in["arguments"])}}
			d.args[index] = true
		}
	case "response.output_item.done":
		event.parts = d.responseSnapshot(item, index, false)
	case "response.completed", "response.done", "response.incomplete":
		response := obj(in["response"])
		if response == nil {
			response = in
		}
		for i, v := range list(response["output"]) {
			event.parts = append(event.parts, d.responseSnapshot(obj(v), int64(i), true)...)
		}
		d.done = true
		d.finish = responsesReason(response)
		if d.outcome.Code == "responses_incomplete" && d.finish == stop {
			d.finish = length
		}
	}
	return event
}

// Consume the pending reasoning in output order, even when a single final
// snapshot contains multiple reasoning/call pairs.
func (d *streamDecoder) responseCall(item object, index int64) part {
	p := readCall(Responses, item)
	p.index = index
	if !d.seen[index] && p.id != "" && len(d.sealed) > 0 {
		p.id = d.attach(p.id, reasoningMarker, asJSON(d.sealed))
		d.sealed = nil
		d.sealedBytes = 0
	}
	return p
}

// Some relays send only terminal snapshots. Fill missing parts without
// duplicating text or function arguments already delivered as deltas.
func (d *streamDecoder) responseSnapshot(item object, index int64, terminal bool) []part {
	seen := d.seen[index]
	switch item["type"] {
	case "function_call":
		if seen && d.args[index] {
			return nil
		}
		p := d.responseCall(item, index)
		if seen {
			p.id = ""
			p.name = ""
		}
		if d.args[index] {
			p.args = ""
		}
		d.seen[index] = true
		d.args[index] = true
		return []part{p}
	case "message":
		if !seen {
			d.seen[index] = true
			parts, _ := readSimple(item["content"])
			return parts
		}
	case "reasoning":
		if (!terminal || !seen) && str(item["encrypted_content"]) != "" && (d.to == Chat || d.to == Messages) {
			d.sealed = append(d.sealed, item)
			d.sealedBytes += len(asJSON(item))
		}
		if !seen {
			d.seen[index] = true
			return []part{{kind: "thinking", text: reasoningText(item, d.to)}}
		}
	}
	return nil
}
