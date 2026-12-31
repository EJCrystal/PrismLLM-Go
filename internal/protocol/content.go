package protocol

import (
	"fmt"
	"strings"
)

// Ordered blocks keep text, images, function calls and results interleaved.
type part struct {
	kind            string
	text            string
	id, name, args  string
	signature       string
	mime, data, url string
	result          []part
	index           int64
}

type turn struct {
	role      string
	parts     []part
	reasoning []object
}

func (t turn) has(kind string) bool {
	for _, p := range t.parts {
		if p.kind == kind {
			return true
		}
	}
	return false
}

func readImage(block object) (part, error) {
	image := part{kind: "image"}
	switch {
	case block["source"] != nil:
		source := obj(block["source"])
		switch source["type"] {
		case "base64":
			image.mime = str(source["media_type"])
			image.data = str(source["data"])
		case "url":
			image.url = str(source["url"])
		}
	case block["image_url"] != nil:
		value := block["image_url"]
		image.url = first(str(value), str(obj(value)["url"]))
		if strings.HasPrefix(image.url, "data:") {
			media, data, ok := strings.Cut(image.url[5:], ",")
			if !ok || !strings.HasSuffix(media, ";base64") {
				return part{}, unsupported("image_url")
			}
			image.mime, _, _ = strings.Cut(media, ";")
			image.data = data
			image.url = ""
		}
	case block["inlineData"] != nil:
		inline := obj(block["inlineData"])
		image.mime = str(inline["mimeType"])
		image.data = str(inline["data"])
	case block["fileData"] != nil:
		file := obj(block["fileData"])
		image.mime = str(file["mimeType"])
		image.url = str(file["fileUri"])
	}
	if image.url != "" && image.mime == "" {
		image.mime = "image/png"
	}
	if !strings.HasPrefix(image.mime, "image/") || (image.data == "" && image.url == "") {
		return part{}, unsupported("image")
	}
	return image, nil
}

func (p part) image(to string) object {
	if to == Gemini {
		if p.url != "" {
			return object{"fileData": object{"mimeType": p.mime, "fileUri": p.url}}
		}
		return object{"inlineData": object{"mimeType": p.mime, "data": p.data}}
	}
	if to == Messages {
		source := object{"type": "base64", "media_type": p.mime, "data": p.data}
		if p.url != "" {
			source = object{"type": "url", "url": p.url}
		}
		return object{"type": "image", "source": source}
	}
	url := p.url
	if url == "" {
		url = "data:" + p.mime + ";base64," + p.data
	}
	if to == Responses {
		return object{"type": "input_image", "image_url": url}
	}
	return object{"type": "image_url", "image_url": object{"url": url}}
}

func textBlock(to, role, value string) object {
	if to == Gemini {
		return object{"text": value}
	}
	kind := "text"
	if to == Responses {
		kind = "input_text"
		if role == "assistant" {
			kind = "output_text"
		}
	}
	return object{"type": kind, "text": value}
}
func (p part) block(to, role string) object {
	switch p.kind {
	case "image":
		return p.image(to)
	case "call":
		switch to {
		case Chat:
			return object{"type": "function", "id": p.id, "function": object{"name": p.name, "arguments": first(p.args, "{}")}}
		case Responses:
			return object{"type": "function_call", "call_id": p.id, "name": p.name, "arguments": first(p.args, "{}")}
		case Messages:
			return object{"type": "tool_use", "id": p.id, "name": p.name, "input": arguments(p.args)}
		case Gemini:
			call := object{"name": p.name, "args": arguments(p.args)}
			if p.id != "" {
				call["id"] = p.id
			}
			out := object{"functionCall": call}
			if p.signature != "" {
				out["thoughtSignature"] = p.signature
			}
			return out
		}
	case "thinking":
		if to == Messages {
			return object{"type": "thinking", "thinking": p.text, "signature": p.signature}
		}
		if to == Gemini {
			out := object{"thought": true, "text": p.text}
			if p.signature != "" {
				out["thoughtSignature"] = p.signature
			}
			return out
		}
	case "refusal":
		if to == Responses {
			return object{"type": "refusal", "refusal": p.text}
		}
	}
	return textBlock(to, role, p.text)
}

func readSimplePart(block object) (part, error) {
	switch str(block["type"]) {
	case "text", "input_text", "output_text", "reasoning_text", "summary_text":
		return part{kind: "text", text: str(block["text"])}, nil
	case "refusal":
		return part{kind: "refusal", text: str(block["refusal"])}, nil
	case "image", "image_url", "input_image":
		return readImage(block)
	case "tool_reference":
		name := str(block["tool_name"])
		if name != "" {
			return part{kind: "text", text: "Tool " + name + " is loaded and can be called now."}, nil
		}
	case "":
		if text, ok := block["text"].(string); ok {
			return part{kind: "text", text: text}, nil
		}
		if block["inlineData"] != nil || block["fileData"] != nil {
			return readImage(block)
		}
	}
	return part{}, unsupported("content.type")
}

func readSimple(value any) ([]part, error) {
	if s, ok := value.(string); ok {
		return []part{{kind: "text", text: s}}, nil
	}
	if value != nil && list(value) == nil {
		return nil, unsupported("content")
	}
	var parts []part
	for i, v := range list(value) {
		p, err := readSimplePart(obj(v))
		if err != nil {
			return nil, fmt.Errorf("content[%d]: %w", i, err)
		}
		parts = append(parts, p)
	}
	return parts, nil
}
func textOnly(value any) (string, error) {
	parts, err := readSimple(value)
	if err != nil {
		return "", err
	}
	var text []string
	for _, p := range parts {
		if p.kind == "image" {
			return "", unsupported("system.image")
		}
		text = append(text, p.text)
	}
	return strings.Join(text, "\n"), nil
}

func readCall(from string, block object) part {
	call := part{kind: "call", id: str(block["id"]), name: str(block["name"]), args: str(block["arguments"])}
	switch from {
	case Chat:
		fn := obj(block["function"])
		call.name = str(fn["name"])
		call.args = str(fn["arguments"])
	case Responses:
		call.id = first(str(block["call_id"]), call.id)
	case Messages:
		if block["input"] != nil {
			call.args = asJSON(block["input"])
		}
	case Gemini:
		fn := obj(block["functionCall"])
		call.id = str(fn["id"])
		call.name = str(fn["name"])
		call.signature = str(block["thoughtSignature"])
		if fn["args"] != nil {
			call.args = asJSON(fn["args"])
		}
	}
	return call
}
func readResult(id string, value any) (part, error) {
	parts, err := readSimple(value)
	return part{kind: "result", id: id, result: parts}, err
}
func (p part) resultBlock(to string) (object, []object) {
	var texts []string
	var images []object
	for _, r := range p.result {
		if r.kind == "image" {
			images = append(images, r.image(to))
		} else if r.text != "" {
			texts = append(texts, r.text)
		}
	}
	text := strings.Join(texts, "\n")
	if to == Chat {
		var follow []object
		if len(images) > 0 {
			note := "[The tool returned an image; it follows in the next message.]"
			if len(images) > 1 {
				note = fmt.Sprintf("[The tool returned %d images; they follow in the next message.]", len(images))
			}
			if text != "" {
				text += "\n\n"
			}
			text += note
			source := "tool call " + p.id
			if p.name != "" {
				source = p.name + " (" + source + ")"
			}
			follow = append([]object{textBlock(Chat, "user", "[From the result of "+source+":]")}, images...)
		}
		return object{"role": "tool", "tool_call_id": p.id, "content": text}, follow
	}
	if to == Gemini {
		response := object{"name": p.name, "id": p.id, "response": object{"content": text}}
		if len(images) > 0 {
			response["parts"] = images
		}
		return object{"functionResponse": response}, nil
	}
	var value any = text
	if len(images) > 0 {
		if text != "" {
			images = append([]object{textBlock(to, "user", text)}, images...)
		}
		value = images
	}
	if to == Responses {
		return object{"type": "function_call_output", "call_id": p.id, "output": value}, nil
	}
	return object{"type": "tool_result", "tool_use_id": p.id, "content": value}, nil
}
