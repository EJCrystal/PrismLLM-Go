package gateway

import (
	"bytes"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

// searchOutput retains the completed items for the terminal Responses object.
// Each streamed item is flushed as one batch of ordered SSE events.
type searchOutput struct {
	turn     *proxyTurn
	id       string
	created  int64
	items    []fields
	sequence int
	pending  bytes.Buffer
}

func (t *proxyTurn) newSearchOutput() *searchOutput {
	return &searchOutput{
		turn:    t,
		id:      "resp_" + strings.ReplaceAll(store.NewID(), "-", "")[:24],
		created: time.Now().Unix(),
		items:   []fields{},
	}
}

func (o *searchOutput) response(status string) fields {
	return fields{"id": o.id, "object": "response", "created_at": o.created, "status": status, "model": o.turn.log.Alias}
}

func (o *searchOutput) event(kind string, body fields) {
	body["type"] = kind
	body["sequence_number"] = o.sequence
	o.sequence++
	fmt.Fprintf(&o.pending, "event: %s\ndata: ", kind)
	// Events consist only of JSON values built below. Encode also appends the first newline.
	_ = json.NewEncoder(&o.pending).Encode(body)
	o.pending.WriteByte('\n')
}

// Delay the first write until we have output so an upstream failure can still be retried.
func (o *searchOutput) start() {
	if o.sequence != 0 {
		return
	}
	response := o.response("in_progress")
	response["output"] = []fields{}
	o.event("response.created", fields{"response": response})
}

func (o *searchOutput) flush() *proxyFailure {
	defer o.pending.Reset()
	if o.turn.log.FirstTokenMs == 0 {
		o.turn.log.FirstTokenMs = max(1, time.Now().UnixMilli()-o.turn.log.CreatedAt)
	}
	return o.turn.writeResponse(o.pending.Bytes(), http.StatusOK, true)
}

// Restore each value once before reusing it in deltas, item snapshots and the
// final response. In particular, function arguments contain nested JSON.
func (o *searchOutput) restore(key, value string) string {
	mask := o.turn.mask
	if !mask.HasBindings() {
		return value
	}
	data, _ := json.Marshal(map[string]string{key: value})
	var restored map[string]string
	if json.Unmarshal(mask.RestoreJSON(data), &restored) != nil {
		return value
	}
	return restored[key]
}

func (o *searchOutput) addItem(item fields, emit func(index int)) *proxyFailure {
	index := len(o.items)
	o.items = append(o.items, item)
	if !o.turn.log.Stream {
		return nil
	}
	o.start()
	emit(index)
	o.event("response.output_item.done", fields{"output_index": index, "item": item})
	return o.flush()
}

func (o *searchOutput) addText(text string, refusal bool) *proxyFailure {
	id := fmt.Sprintf("msg_%s_%d", o.id, len(o.items))
	kind, key := "output_text", "text"
	if refusal {
		kind, key = "refusal", "refusal"
	}
	text = o.restore(key, text)
	part := fields{"type": kind, key: text}
	if !refusal {
		part["annotations"] = []string{}
		part["logprobs"] = []string{}
	}
	item := fields{"id": id, "type": "message", "role": "assistant", "status": "completed", "content": []fields{part}}
	return o.addItem(item, func(index int) {
		initial := maps.Clone(item)
		initial["status"] = "in_progress"
		initial["content"] = []fields{}
		o.event("response.output_item.added", fields{"output_index": index, "item": initial})
		empty := maps.Clone(part)
		empty[key] = ""
		o.event("response.content_part.added", fields{"output_index": index, "item_id": id, "content_index": 0, "part": empty})
		delta := fields{"output_index": index, "item_id": id, "content_index": 0, "delta": text}
		done := fields{"output_index": index, "item_id": id, "content_index": 0, key: text}
		if !refusal {
			delta["logprobs"] = []string{}
			done["logprobs"] = []string{}
		}
		o.event("response."+kind+".delta", delta)
		o.event("response."+kind+".done", done)
		o.event("response.content_part.done", fields{"output_index": index, "item_id": id, "content_index": 0, "part": part})
	})
}

func (o *searchOutput) addSearch(query string, urls []string) *proxyFailure {
	id := fmt.Sprintf("ws_%s_%d", o.id, len(o.items))
	sources := make([]fields, 0, len(urls))
	for _, url := range urls {
		if strings.TrimSpace(url) != "" {
			sources = append(sources, fields{"type": "url", "url": url})
		}
	}
	query = o.restore("query", query)
	item := fields{
		"id": id, "type": "web_search_call", "status": "completed",
		"action": fields{"type": "search", "query": query, "queries": []string{query}, "sources": sources},
	}
	return o.addItem(item, func(index int) {
		o.event("response.output_item.added", fields{"output_index": index, "item": item})
		o.event("response.web_search_call.completed", fields{"output_index": index, "item_id": id})
	})
}

func (o *searchOutput) addCall(id, name, args string) *proxyFailure {
	itemID := fmt.Sprintf("fc_%s_%d", o.id, len(o.items))
	if strings.TrimSpace(args) == "" {
		args = "{}"
	}
	args = o.restore("arguments", args)
	item := fields{"id": itemID, "type": "function_call", "call_id": id, "name": name, "arguments": args, "status": "completed"}
	return o.addItem(item, func(index int) {
		initial := maps.Clone(item)
		initial["status"] = "in_progress"
		o.event("response.output_item.added", fields{"output_index": index, "item": initial})
		o.event("response.function_call_arguments.delta", fields{"output_index": index, "item_id": itemID, "delta": args})
		o.event("response.function_call_arguments.done", fields{"output_index": index, "item_id": itemID, "arguments": args})
	})
}

func (o *searchOutput) complete(reason string) *proxyFailure {
	status := "completed"
	if reason == "length" || reason == "content_filter" {
		status = "incomplete"
	}
	response := o.response(status)
	response["output"] = o.items
	if status == "incomplete" {
		if reason == "length" {
			reason = "max_output_tokens"
		}
		response["incomplete_details"] = fields{"reason": reason}
	}
	if o.turn.log.UsageKnown {
		response["usage"] = o.turn.log.Usage.ResponsesUsage()
	}
	if o.turn.log.Stream {
		o.start()
		o.event("response."+status, fields{"response": response})
		return o.flush()
	}
	data, err := json.Marshal(response)
	if err != nil {
		return failure(500, "search_response_error", "搜索响应编码失败")
	}
	return o.turn.writeResponse(data, http.StatusOK, false)
}

func (o *searchOutput) fail(f *proxyFailure) {
	if !o.turn.committed || !o.turn.log.Stream || f.status == 499 {
		return
	}
	response := o.response("failed")
	response["error"] = fields{"code": f.code, "message": f.message}
	o.event("response.failed", fields{"response": response})
	o.flush()
}
