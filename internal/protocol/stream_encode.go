package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

type outputBlock struct {
	part
	number  int
	content strings.Builder
}

type streamEncoder struct {
	completion
	to       string
	emit     func([]byte) error
	started  bool
	sequence int
	open     *outputBlock
	blocks   []*outputBlock
	tools    map[int64]*outputBlock
	buffered int
}

func (e *streamEncoder) send(event string, data object) error {
	var frame []byte
	if event != "" {
		data["type"] = event
		if e.to == Responses {
			data["sequence_number"] = e.sequence
			e.sequence++
		}
		frame = append(frame, "event: "+event+"\n"...)
	}
	body, err := json.Marshal(data)
	if err != nil {
		return err
	}
	frame = append(frame, "data: "...)
	frame = append(frame, body...)
	frame = append(frame, '\n', '\n')
	return e.emit(frame)
}
func (e *streamEncoder) begin() error {
	if e.started {
		return nil
	}
	e.started = true
	switch e.to {
	case Messages:
		message := object{"id": e.id, "type": "message", "role": "assistant", "model": e.model, "content": []object{}, "stop_reason": nil, "stop_sequence": nil, "usage": Usage{}.encode(Messages)}
		return e.send("message_start", object{"message": message})
	case Chat:
		return e.chatChunk(object{"role": "assistant"}, nil)
	case Responses:
		return e.send("response.created", object{"response": e.responsesEnvelope("in_progress", []object{})})
	}
	return nil
}

func (e *streamEncoder) accept(delta streamDelta) error {
	if delta.start || len(delta.parts) > 0 {
		if err := e.begin(); err != nil {
			return err
		}
	}
	if delta.boundary {
		if err := e.closeText(); err != nil {
			return err
		}
	}
	for _, p := range delta.parts {
		if p.kind == "call" {
			if err := e.callDelta(p); err != nil {
				return err
			}
			continue
		}
		if p.text == "" && p.signature == "" {
			continue
		}
		if err := e.textDelta(p); err != nil {
			return err
		}
	}
	return nil
}

func (e *streamEncoder) textDelta(p part) error {
	switch e.to {
	case Chat:
		if p.text == "" {
			return nil
		}
		field := "content"
		if p.kind == "refusal" {
			field = "refusal"
		} else if p.kind == "thinking" {
			field = "reasoning_content"
		}
		return e.chatChunk(object{field: p.text}, nil)
	case Gemini:
		return e.send("", e.geminiChunk([]object{p.block(Gemini, "assistant")}, ""))
	case Messages:
		if p.kind == "refusal" {
			p.kind = "text"
		}
	}
	if e.open == nil || e.open.kind != p.kind {
		if err := e.closeText(); err != nil {
			return err
		}
		block := &outputBlock{part: part{kind: p.kind}, number: len(e.blocks)}
		e.open = block
		e.blocks = append(e.blocks, block)
		if err := e.openBlock(block); err != nil {
			return err
		}
	}
	block := e.open
	if e.to == Responses {
		if err := e.buffer(block, p.text); err != nil {
			return err
		}
		return e.responseDelta(block, p.text)
	}
	if p.text != "" {
		delta := object{"type": p.kind + "_delta", p.kind: p.text}
		if err := e.messageDelta(block, delta); err != nil {
			return err
		}
	}
	if p.signature != "" {
		if err := e.messageDelta(block, object{"type": "signature_delta", "signature": p.signature}); err != nil {
			return err
		}
		return e.closeText()
	}
	return nil
}

func (e *streamEncoder) callDelta(p part) error {
	if err := e.closeText(); err != nil {
		return err
	}
	block := e.tools[p.index]
	newCall := block == nil
	if newCall {
		block = &outputBlock{part: part{kind: "call", index: p.index, id: first(p.id, fmt.Sprintf("call_%d", len(e.tools))), name: p.name}, number: len(e.blocks)}
		e.blocks = append(e.blocks, block)
		e.tools[p.index] = block
		if err := e.openBlock(block); err != nil {
			return err
		}
	} else {
		if p.id != "" {
			block.id = p.id
		}
		if p.name != "" {
			block.name = p.name
		}
	}
	if p.args != "" {
		if e.to == Responses || e.to == Gemini {
			if err := e.buffer(block, p.args); err != nil {
				return err
			}
		} else {
			// Chat and Messages stream arguments directly. Only remember their presence.
			block.args = "sent"
		}
	}
	switch e.to {
	case Chat:
		fn := object{}
		call := object{"type": "function", "index": block.number, "function": fn}
		if newCall || p.id != "" {
			call["id"] = block.id
		}
		if p.name != "" {
			fn["name"] = p.name
		}
		if p.args != "" {
			fn["arguments"] = p.args
		}
		return e.chatChunk(object{"tool_calls": []object{call}}, nil)
	case Messages:
		if p.args != "" {
			return e.messageDelta(block, object{"type": "input_json_delta", "partial_json": p.args})
		}
	case Responses:
		if p.args != "" {
			return e.responseDelta(block, p.args)
		}
	}
	return nil
}
func (e *streamEncoder) buffer(block *outputBlock, text string) error {
	e.buffered += len(text)
	if e.buffered > maxStreamState {
		return e.fail(ErrEventTooLarge, false)
	}
	block.content.WriteString(text)
	return nil
}
func (e *streamEncoder) openBlock(block *outputBlock) error {
	switch e.to {
	case Messages:
		return e.send("content_block_start", object{"index": block.number, "content_block": block.block(Messages, "assistant")})
	case Responses:
		item := responseItem(e.id, block.number, block.part, "in_progress")
		if err := e.send("response.output_item.added", object{"output_index": block.number, "item": item}); err != nil {
			return err
		}
		if block.kind == "call" {
			return nil
		}
		event := block.responseFields(e.id)
		event["part"] = responsePart(block.part)
		if block.kind == "thinking" {
			return e.send("response.reasoning_summary_part.added", event)
		}
		return e.send("response.content_part.added", event)
	}
	return nil
}
func (e *streamEncoder) closeText() error {
	if e.open == nil {
		return nil
	}
	block := e.open
	e.open = nil
	if e.to == Messages {
		return e.send("content_block_stop", object{"index": block.number})
	}
	return nil
}
func (e *streamEncoder) messageDelta(block *outputBlock, delta object) error {
	return e.send("content_block_delta", object{"index": block.number, "delta": delta})
}
func (e *streamEncoder) chatChunk(delta object, finish any) error {
	chunk := object{"id": e.id, "object": "chat.completion.chunk", "model": e.model, "created": e.created, "choices": []object{{"index": 0, "delta": delta, "finish_reason": finish}}}
	if finish != nil && e.usageKnown {
		chunk["usage"] = e.usage.encode(Chat)
	}
	return e.send("", chunk)
}

func (block *outputBlock) responseFields(id string) object {
	item := responseItem(id, block.number, block.part, "in_progress")
	data := object{"item_id": item["id"], "output_index": block.number}
	switch block.kind {
	case "thinking":
		data["summary_index"] = 0
	case "text", "refusal":
		data["content_index"] = 0
	}
	return data
}
func (block *outputBlock) responseType() string {
	switch block.kind {
	case "call":
		return "response.function_call_arguments"
	case "thinking":
		return "response.reasoning_summary_text"
	case "refusal":
		return "response.refusal"
	default:
		return "response.output_text"
	}
}
func (e *streamEncoder) responseDelta(block *outputBlock, delta string) error {
	event := block.responseFields(e.id)
	event["delta"] = delta
	if block.kind == "text" {
		event["logprobs"] = []string{}
	}
	return e.send(block.responseType()+".delta", event)
}
func (e *streamEncoder) finishResponse() error {
	status := e.finish.responseStatus()
	items := make([]object, 0, len(e.blocks))
	for _, block := range e.blocks {
		event := block.responseFields(e.id)
		switch block.kind {
		case "call":
			block.args = block.content.String()
			event["arguments"] = block.args
		case "refusal":
			block.text = block.content.String()
			event["refusal"] = block.text
		default:
			block.text = block.content.String()
			event["text"] = block.text
			if block.kind == "text" {
				event["logprobs"] = []string{}
			}
		}
		if err := e.send(block.responseType()+".done", event); err != nil {
			return err
		}
		if block.kind != "call" {
			event = block.responseFields(e.id)
			event["part"] = responsePart(block.part)
			name := "response.content_part.done"
			if block.kind == "thinking" {
				name = "response.reasoning_summary_part.done"
			}
			if err := e.send(name, event); err != nil {
				return err
			}
		}
		item := responseItem(e.id, block.number, block.part, status)
		items = append(items, item)
		if err := e.send("response.output_item.done", object{"output_index": block.number, "item": item}); err != nil {
			return err
		}
	}
	return e.send("response."+status, object{"response": e.responsesEnvelope(status, items)})
}
func (e *streamEncoder) complete(finish reason) error {
	if err := e.begin(); err != nil {
		return err
	}
	if err := e.closeText(); err != nil {
		return err
	}
	e.finish = finish
	tools := []object{}
	for _, block := range e.blocks {
		if block.kind != "call" {
			continue
		}
		if block.content.Len() == 0 && block.args == "" {
			if err := e.callDelta(part{kind: "call", index: block.index, args: "{}"}); err != nil {
				return err
			}
		}
		switch e.to {
		case Messages:
			if err := e.send("content_block_stop", object{"index": block.number}); err != nil {
				return err
			}
		case Gemini:
			block.args = block.content.String()
			tools = append(tools, block.block(Gemini, "assistant"))
		}
	}
	switch e.to {
	case Chat:
		if err := e.chatChunk(object{}, finish); err != nil {
			return err
		}
		return e.emit([]byte("data: [DONE]\n\n"))
	case Messages:
		delta := object{"stop_reason": finish.forMessages(), "stop_sequence": nil}
		if err := e.send("message_delta", object{"delta": delta, "usage": e.usage.encode(Messages)}); err != nil {
			return err
		}
		return e.send("message_stop", object{})
	case Gemini:
		return e.send("", e.geminiChunk(tools, finish))
	case Responses:
		return e.finishResponse()
	}
	return nil
}

func (e *streamEncoder) fail(cause error, emitBeforeContent bool) error {
	// Before any output the caller can still retry or select a normal HTTP error.
	if !e.started && !emitBeforeContent {
		return cause
	}
	message := "upstream stream interrupted"
	var failure *StreamError
	if errors.As(cause, &failure) {
		message = failure.Message
	} else if errors.Is(cause, ErrEventTooLarge) {
		message = ErrEventTooLarge.Error()
	}
	problem := object{"type": "api_error", "message": message}
	var err error
	switch e.to {
	case Chat:
		err = e.send("", object{"error": problem})
		if err == nil {
			err = e.emit([]byte("data: [DONE]\n\n"))
		}
	case Messages:
		err = e.send("error", object{"error": problem})
	case Gemini:
		err = e.send("", object{"error": object{"code": 500, "status": "INTERNAL", "message": message}})
	case Responses:
		response := e.responsesEnvelope("failed", []object{})
		response["error"] = object{"code": "server_error", "message": message}
		err = e.send("response.failed", object{"response": response})
	}
	return errors.Join(cause, err)
}
