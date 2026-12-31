package gateway

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strings"
)

// A stream can break at both transport boundaries and token boundaries. Delay
// only events ending in a possible placeholder, never an entire completion.
type redactionStream struct {
	frame     []byte
	lineStart int
	oversize  bool
	pending   *redactionFrame
}

type redactionFrame struct {
	lines    []string
	event    string
	value    any
	tails    map[string]string
	previous *redactionFrame
	cut      map[string]string
}

var tagTail = regexp.MustCompile(`(?:\{$|\{\{[ \t]*[a-zA-Z_0-9]{0,33}[ \t]*\}?$)`)
var bareTagTail = regexp.MustCompile(`[a-zA-Z0-9_]{7,33}$`)

func (d *redaction) partialTag(text string) string {
	suffix := text[max(0, len(text)-80):]
	if tail := tagTail.FindString(suffix); tail != "" {
		return tail
	}
	// Some models omit the braces. Only hold a bare prefix if it is known.
	suffix = bareTagTail.FindString(suffix)
	if strings.Contains(suffix, "_") {
		for tag := range d.bindings {
			if len(tag)-4 > len(suffix) && strings.EqualFold(tag[2:2+len(suffix)], suffix) {
				return suffix
			}
		}
	}
	return ""
}

func (f *redactionFrame) restore(d *redaction, text, key string, escaped bool) string {
	if f.cut != nil {
		return strings.TrimSuffix(text, f.cut[key])
	}
	if f.previous != nil {
		if tail := f.previous.tails[key]; tail != "" {
			if f.previous.cut == nil {
				f.previous.cut = map[string]string{}
			}
			f.previous.cut[key] = tail
			text = tail + text
		}
	}
	if tail := d.partialTag(text); tail != "" {
		f.tails[key] = tail
	}
	return d.restoreText(text, escaped || strings.Contains(f.event, "function_call_arguments") || strings.Contains(f.event, "input_json_delta"))
}

func (f *redactionFrame) rewrite(d *redaction) {
	f.value = d.walk(f.value, redactionPath{stream: f, streamKey: f.event}, true)
}

func (f *redactionFrame) write(d *redaction, out *bytes.Buffer) {
	if f.cut != nil {
		f.rewrite(d)
	}
	data, err := json.Marshal(f.value)
	if err != nil {
		out.WriteString(strings.Join(f.lines, "\n"))
		return
	}
	written := false
	for i, line := range f.lines {
		if strings.HasPrefix(line, "data:") {
			if written {
				continue
			}
			written = true
			out.WriteString("data: ")
			out.Write(data)
			if strings.HasSuffix(line, "\r") {
				out.WriteByte('\r')
			}
		} else {
			out.WriteString(line)
		}
		if i < len(f.lines)-1 {
			out.WriteByte('\n')
		}
	}
}

func (d *redaction) flushFrame(out *bytes.Buffer) {
	if d.stream.pending != nil {
		d.stream.pending.write(d, out)
		d.stream.pending = nil
	}
}

func (d *redaction) restoreFrame(out *bytes.Buffer) {
	stream := &d.stream
	raw := string(stream.frame)
	stream.frame = nil
	stream.lineStart = 0
	f := &redactionFrame{lines: strings.Split(raw, "\n"), tails: map[string]string{}}
	var payload []string
	for _, line := range f.lines {
		if v, ok := strings.CutPrefix(line, "data:"); ok {
			payload = append(payload, strings.TrimPrefix(v, " "))
		}
		if v, ok := strings.CutPrefix(line, "event:"); ok {
			f.event = strings.TrimSpace(v)
		}
	}
	if len(payload) == 0 {
		out.WriteString(raw)
		return
	}
	joined := strings.Join(payload, "\n")
	obj, ok := redactionJSON([]byte(joined))
	root, _ := obj.(fields)
	if f.event == "" {
		f.event, _ = root["type"].(string)
	}
	if !ok || root["error"] != nil || f.event == "error" || f.event == "response.failed" {
		d.flushFrame(out)
		out.WriteString(raw)
		return
	}
	f.value = obj
	f.previous = stream.pending
	f.rewrite(d)
	f.previous = nil
	d.flushFrame(out)
	if len(f.tails) > 0 {
		stream.pending = f
	} else {
		f.write(d, out)
	}
}

// Pass nil at EOF to preserve a final event that lacks a blank separator.
func (d *redaction) restoreSSE(chunk []byte) []byte {
	if d == nil || len(d.bindings) == 0 {
		return chunk
	}
	stream := &d.stream
	var out bytes.Buffer
	if chunk == nil {
		if len(stream.frame) > 0 {
			d.restoreFrame(&out)
		}
		d.flushFrame(&out)
		return out.Bytes()
	}
	for len(chunk) > 0 {
		next := bytes.IndexByte(chunk, '\n')
		if stream.oversize || len(stream.frame)+len(chunk) > 32<<20 {
			d.flushFrame(&out)
			out.Write(stream.frame)
			stream.frame = nil
			stream.lineStart = 0
			stream.oversize = true
			if next < 0 {
				out.Write(chunk)
				break
			}
			out.Write(chunk[:next+1])
			if len(bytes.TrimSpace(chunk[:next+1])) == 0 {
				stream.oversize = false
			}
			chunk = chunk[next+1:]
			continue
		}
		if next < 0 {
			stream.frame = append(stream.frame, chunk...)
			break
		}
		stream.frame = append(stream.frame, chunk[:next+1]...)
		chunk = chunk[next+1:]
		line := stream.frame[stream.lineStart:]
		stream.lineStart = len(stream.frame)
		if len(bytes.TrimSpace(line)) == 0 {
			d.restoreFrame(&out)
		}
	}
	return out.Bytes()
}
