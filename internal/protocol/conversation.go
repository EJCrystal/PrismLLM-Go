package protocol

import (
	"fmt"
	"strings"
)

type conversation struct {
	from, to string
	system   []string
	turns    []turn
	calls    map[string]string
	pending  map[string][]string
}

func (c Converter) translateTurns(from, to, model string, in, out object) error {
	conv := conversation{from: from, to: to, calls: make(map[string]string), pending: make(map[string][]string)}
	messages := in["messages"]
	system := in["system"]
	key := "messages"
	switch from {
	case Responses:
		key = "input"
		messages = in[key]
		system = in["instructions"]
	case Gemini:
		key = "contents"
		messages = in[key]
		system = in["systemInstruction"]
		if obj(system) != nil {
			system = obj(system)["parts"]
		}
	}
	if system != nil {
		text, err := textOnly(system)
		if err != nil {
			return err
		}
		if text != "" {
			conv.system = append(conv.system, text)
		}
	}
	if text, ok := messages.(string); ok && (from == Responses || from == Gemini) {
		conv.turns = append(conv.turns, turn{role: "user", parts: []part{{kind: "text", text: text}}})
	} else if list(messages) == nil {
		return unsupported(key)
	}
	for i, value := range list(messages) {
		message := obj(value)
		if message == nil {
			return unsupported(fmt.Sprintf("%s[%d]", key, i))
		}
		role := str(message["role"])
		if role == "system" || role == "developer" {
			text, err := textOnly(message["content"])
			if err != nil {
				return err
			}
			if from == Messages && to == Responses && len(conv.turns) > 0 {
				conv.turns = append(conv.turns, turn{role: "user", parts: []part{{kind: "text", text: "<system-reminder>\n" + text + "\n</system-reminder>"}}})
			} else if text != "" {
				conv.system = append(conv.system, text)
			}
			continue
		}
		t, err := conv.parseTurn(message)
		if err != nil {
			return fmt.Errorf("%s[%d]: %w", key, i, err)
		}
		if len(t.parts) == 0 {
			continue
		}
		if from == Chat || from == Messages {
			c.recoverCalls(&t, to)
		}
		if err := conv.add(t); err != nil {
			return fmt.Errorf("%s[%d]: %w", key, i, err)
		}
	}
	if to == Gemini {
		conv.prepareGeminiHistory(model, out)
	}
	conv.emit(out)
	return nil
}

// prepareGeminiHistory applies signatures after merging parallel calls. Claude
// endpoints require genuine signatures, even when served over the Gemini API.
func (conv *conversation) prepareGeminiHistory(model string, out object) {
	const placeholder = "skip_thought_signature_validator"
	claude := strings.HasPrefix(strings.ToLower(model), "claude")
	for _, t := range conv.turns {
		firstCall := true
		for i := range t.parts {
			p := &t.parts[i]
			if claude && p.signature == placeholder {
				p.signature = ""
			}
			switch p.kind {
			case "call":
				if !claude && firstCall && p.signature == "" {
					p.signature = placeholder
				}
				firstCall = false
			case "thinking":
				if claude && p.signature == "" {
					p.kind = "text"
					if strings.TrimSpace(p.text) == "" {
						p.text = ""
					}
					cfg := obj(out["generationConfig"])
					delete(cfg, "thinkingConfig")
					if len(cfg) == 0 {
						delete(out, "generationConfig")
					}
				}
			}
		}
	}
}

func (conv *conversation) parseTurn(m object) (turn, error) {
	t := turn{role: str(m["role"])}
	var err error
	switch conv.from {
	case Chat:
		if t.role == "tool" {
			p, err := readResult(str(m["tool_call_id"]), m["content"])
			return turn{role: "user", parts: []part{p}}, err
		}
		t.parts, err = readSimple(m["content"])
		for _, value := range list(m["tool_calls"]) {
			t.parts = append(t.parts, readCall(Chat, obj(value)))
		}
	case Messages:
		if _, ok := m["content"].(string); ok {
			t.parts, err = readSimple(m["content"])
			return t, err
		}
		if list(m["content"]) == nil {
			return t, unsupported("content")
		}
		for i, v := range list(m["content"]) {
			block := obj(v)
			var p part
			switch str(block["type"]) {
			case "tool_use":
				p = readCall(Messages, block)
				p.signature = str(block["signature"])
			case "tool_result":
				p, err = readResult(str(block["tool_use_id"]), block["content"])
			case "thinking":
				if conv.to == Responses {
					continue
				}
				p = part{kind: "thinking", text: str(block["thinking"]), signature: str(block["signature"])}
			case "redacted_thinking":
				if conv.to == Gemini {
					return t, unsupported("content.redacted_thinking")
				}
				continue
			default:
				p, err = readSimplePart(block)
			}
			if err != nil {
				return t, fmt.Errorf("content[%d]: %w", i, err)
			}
			t.parts = append(t.parts, p)
		}
	case Responses:
		switch str(m["type"]) {
		case "", "message":
			t.role = first(t.role, "user")
			t.parts, err = readSimple(m["content"])
		case "function_call":
			t.role = "assistant"
			t.parts = []part{readCall(Responses, m)}
		case "function_call_output":
			result, err := readResult(str(m["call_id"]), m["output"])
			return turn{role: "user", parts: []part{result}}, err
		case "reasoning", "web_search_call", "additional_tools":
			return t, nil
		default:
			return t, unsupported("type")
		}
	case Gemini:
		if t.role == "model" {
			t.role = "assistant"
		}
		t.role = first(t.role, "user")
		for i, v := range list(m["parts"]) {
			p, err := conv.geminiPart(obj(v))
			if err != nil {
				return t, fmt.Errorf("parts[%d]: %w", i, err)
			}
			t.parts = append(t.parts, p)
		}
	}
	return t, err
}

func (conv *conversation) geminiPart(block object) (part, error) {
	if block["functionCall"] != nil {
		call := readCall(Gemini, block)
		if call.id == "" {
			call.id = fmt.Sprintf("call_%d_%d", len(conv.turns), len(conv.pending[call.name])) + "_" + call.name
		}
		conv.pending[call.name] = append(conv.pending[call.name], call.id)
		return call, nil
	}
	if response := obj(block["functionResponse"]); response != nil {
		name := str(response["name"])
		id := str(response["id"])
		pending := conv.pending[name]
		for i, next := range pending {
			if id == "" || id == next {
				id = next
				conv.pending[name] = append(pending[:i], pending[i+1:]...)
				break
			}
		}
		if id == "" {
			return part{}, unsupported("functionResponse.name")
		}
		value := response["response"]
		text := str(value)
		if data := obj(value); data != nil {
			text = str(data["content"])
			if text == "" && len(data) == 1 {
				text = first(str(data["output"]), str(data["error"]))
			}
		}
		if text == "" && value != nil {
			text = asJSON(value)
		}
		parts, err := readSimple(response["parts"])
		if text != "" {
			parts = append([]part{{kind: "text", text: text}}, parts...)
		}
		return part{kind: "result", id: id, name: name, result: parts}, err
	}
	if block["thought"] == true {
		return part{}, unsupported("thought")
	}
	return readSimplePart(block)
}

func (conv *conversation) add(t turn) error {
	if t.role != "user" && t.role != "assistant" {
		return unsupported("role")
	}
	for i := range t.parts {
		p := &t.parts[i]
		switch p.kind {
		case "call":
			if p.id == "" || p.name == "" || t.role != "assistant" {
				return unsupported("tool_call.id/name")
			}
			conv.calls[p.id] = p.name
		case "result":
			p.name = conv.calls[p.id]
			if p.id == "" || t.role != "user" || (conv.to == Gemini && p.name == "") {
				return unsupported("tool_result.call_id")
			}
		}
	}
	// Merge consecutive parallel calls and tool results into their original turn.
	if n := len(conv.turns); n > 0 && conv.turns[n-1].role == t.role {
		prev := &conv.turns[n-1]
		joinCalls := t.role == "assistant" && (t.has("call") || prev.has("call"))
		joinResults := t.role == "user" && (t.has("result") || prev.has("result"))
		if joinCalls || joinResults {
			prev.parts = append(prev.parts, t.parts...)
			prev.reasoning = append(prev.reasoning, t.reasoning...)
			return nil
		}
	}
	conv.turns = append(conv.turns, t)
	return nil
}

func (conv *conversation) emit(out object) {
	items := []object{}
	key := "messages"
	separator := "\n"
	if conv.to == Responses {
		key = "input"
		if conv.from == Messages {
			separator = "\n\n"
		}
	}
	if conv.to == Gemini {
		key = "contents"
	}
	if len(conv.system) > 0 {
		system := strings.Join(conv.system, separator)
		switch conv.to {
		case Chat:
			items = append(items, object{"role": "system", "content": system})
		case Messages:
			out["system"] = system
		case Responses:
			out["instructions"] = system
		case Gemini:
			out["systemInstruction"] = object{"parts": []object{{"text": system}}}
		}
	}
	for _, t := range conv.turns {
		switch conv.to {
		case Chat:
			items = append(items, t.chatMessages()...)
		case Responses:
			items = append(items, t.responseItems()...)
		default:
			blocks := make([]object, 0, len(t.parts))
			for _, p := range t.parts {
				if p.kind == "result" {
					result, _ := p.resultBlock(conv.to)
					blocks = append(blocks, result)
					continue
				}
				if p.kind == "text" && p.text == "" {
					continue
				}
				blocks = append(blocks, p.block(conv.to, t.role))
			}
			if len(blocks) == 0 {
				continue
			}
			if conv.to == Messages {
				items = append(items, object{"role": t.role, "content": blocks})
			} else {
				role := t.role
				if role == "assistant" {
					role = "model"
				}
				items = append(items, object{"role": role, "parts": blocks})
			}
		}
	}
	out[key] = items
}

func (t turn) chatMessages() []object {
	var messages, blocks, calls, images []object
	var thinking []string
	for _, p := range t.parts {
		switch p.kind {
		case "call":
			calls = append(calls, p.block(Chat, t.role))
		case "result":
			result, follow := p.resultBlock(Chat)
			messages = append(messages, result)
			images = append(images, follow...)
		case "thinking":
			thinking = append(thinking, p.text)
		default:
			blocks = append(blocks, p.block(Chat, t.role))
		}
	}
	blocks = append(images, blocks...)
	if len(blocks) == 0 && len(calls) == 0 && len(thinking) == 0 {
		return messages
	}
	msg := object{"role": t.role, "content": nil}
	if len(blocks) == 1 && blocks[0]["type"] == "text" {
		msg["content"] = blocks[0]["text"]
	} else if len(blocks) > 0 {
		msg["content"] = blocks
	}
	if len(calls) > 0 {
		msg["tool_calls"] = calls
	}
	if len(thinking) > 0 {
		msg["reasoning_content"] = strings.Join(thinking, "\n")
	}
	return append(messages, msg)
}

func (t turn) responseItems() []object {
	items := t.reasoning
	var content []object
	flush := func() {
		if len(content) > 0 {
			items = append(items, object{"type": "message", "role": t.role, "content": content})
			content = nil
		}
	}
	for _, p := range t.parts {
		switch p.kind {
		case "call":
			flush()
			items = append(items, p.block(Responses, t.role))
		case "result":
			flush()
			result, _ := p.resultBlock(Responses)
			items = append(items, result)
		case "image", "text", "refusal":
			if p.kind == "image" || p.text != "" {
				content = append(content, p.block(Responses, t.role))
			}
		}
	}
	flush()
	return items
}
