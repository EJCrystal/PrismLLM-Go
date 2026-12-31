package protocol

import (
	"errors"
	"strings"
	"testing"
)

func TestNativeChatStream(t *testing.T) {
	for _, newline := range []string{"\n", "\r\n"} {
		input := strings.Join([]string{
			": keep-alive", "",
			`data: {"choices":[{"delta":{"content":"你好"},"finish_reason":"stop"}]}`, "",
			`data: {"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3}}`, "",
			"data: [DONE]", "", "",
		}, newline)
		var output strings.Builder
		usage, err := Stream(t.Context(), Chat, Chat, "alias", strings.NewReader(input), func(chunk []byte) error {
			output.Write(chunk)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if output.String() != input {
			t.Fatalf("forwarded %q, want %q", output.String(), input)
		}
		if usage != (Usage{Input: 7, Output: 3, Total: 10, Fields: UsageInput | UsageOutput}) {
			t.Fatalf("late usage frame: %+v", usage)
		}
	}
}

func TestResponsesStreamInfersSSEBoundary(t *testing.T) {
	const setup = "event: response.completed\r\ndata: {\"type\":\"response.created\"}\r\n"
	const token = "event: response.output_text.delta\r\ndata: {\"delta\":\"hello\"}\r\n  \r\n"
	const terminal = "event: response.completed\r\ndata: {\"response\":{\"status\":\"completed\",\"usage\":{\"output_tokens\":4}}}"
	const input = ": heartbeat\r\n\r\n" + setup + token + "\r\n" + terminal
	const expected = ": heartbeat\r\n\r\n" + setup + "\r\n" + token + "\r\n" + terminal
	var output strings.Builder
	var firstTokenAt string
	observation := StreamObservation{FirstToken: func() {
		if firstTokenAt == "" {
			firstTokenAt = output.String()
		}
	}}
	usage, err := (Converter{}).ObserveStream(t.Context(), Responses, Responses, "alias", strings.NewReader(input), func(chunk []byte) error {
		output.Write(chunk)
		return nil
	}, &observation)
	if err != nil {
		t.Fatal(err)
	}
	if output.String() != expected {
		t.Fatalf("forwarded %q, want %q", output.String(), expected)
	}
	if !strings.HasSuffix(firstTokenAt, token+"\r\n") {
		t.Fatalf("first token reported at %q", firstTokenAt)
	}
	if !observation.Responses.Terminal || !observation.UsageKnown || usage.Output != 4 {
		t.Fatalf("terminal = %+v, usage = %+v", observation.Responses, usage)
	}
}

func TestChatStreamErrorCapturesTailUsage(t *testing.T) {
	const start = "data: {\"choices\":[{\"delta\":{\"content\":\"start\"}}]}\n\n"
	const failure = "data: {\"error\":{\"message\":\"original\"}}\n"
	const tail = "data: {\"error\":{\"message\":\"ignored\"},\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":0}}\n\ndata: [DONE]\n\n"
	for _, to := range []string{Chat, Responses} {
		t.Run(to, func(t *testing.T) {
			var output strings.Builder
			stopped := false
			observation := StreamObservation{BeginChatTail: func() func() { return func() { stopped = true } }}
			usage, err := (Converter{}).ObserveStream(t.Context(), Chat, to, "alias", strings.NewReader(start+failure+tail), func(chunk []byte) error {
				output.Write(chunk)
				return nil
			}, &observation)
			var streamError *StreamError
			if !errors.As(err, &streamError) || streamError.Code != "chat_failed" || streamError.Message != "original" {
				t.Fatalf("failure = %v", err)
			}
			if !stopped || !observation.UsageKnown || usage != (Usage{Input: 3, Total: 3, Fields: UsageInput | UsageOutput}) {
				t.Fatalf("tail cleanup = %t, usage known = %t, usage = %+v", stopped, observation.UsageKnown, usage)
			}
			if !strings.Contains(output.String(), "original") || strings.Contains(output.String(), "ignored") {
				t.Fatalf("forwarded %q", output.String())
			}
		})
	}
}

func TestInterruptedStream(t *testing.T) {
	var output strings.Builder
	_, err := Stream(t.Context(), Chat, Responses, "alias", strings.NewReader("data: {\"choices\":[{\"delta\":{\"content\":\"partial\"}}]}\n\n"), func(chunk []byte) error {
		output.Write(chunk)
		return nil
	})
	if !errors.Is(err, ErrInterrupted) || !strings.Contains(output.String(), "event: response.failed") || strings.Contains(output.String(), "event: response.completed") {
		t.Fatalf("err = %v, output = %s", err, output.String())
	}
}

func translatedEvents(t *testing.T, c Converter, from, to, input string) ([]object, Usage) {
	t.Helper()
	var events []object
	usage, err := c.Stream(t.Context(), from, to, "alias", strings.NewReader(input), func(chunk []byte) error {
		for line := range strings.Lines(string(chunk)) {
			data, ok := strings.CutPrefix(line, "data: ")
			if !ok || strings.TrimSpace(data) == "[DONE]" {
				continue
			}
			event, err := decode([]byte(data))
			if err != nil {
				return err
			}
			events = append(events, event)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("no events")
	}
	return events, usage
}

func TestMessagesToolStream(t *testing.T) {
	const input = `data: {"type":"message_start","message":{"id":"msg_1","usage":{"input_tokens":4,"cache_read_input_tokens":2,"cache_creation_input_tokens":3,"output_tokens":1}}}

data: {"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"call_1","name":"clock","input":{}}}

data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"city\":"}}

data: {"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"\"Paris\"}"}}

data: {"type":"content_block_stop","index":0}

data: {"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":6}}

data: {"type":"message_stop"}

`
	events, usage := translatedEvents(t, Converter{}, Messages, Responses, input)
	want := Usage{Input: 9, Output: 6, Cached: 2, CacheWrite: 3, Total: 15, Fields: UsageInput | UsageOutput | UsageCached | UsageCacheWrite}
	if usage != want {
		t.Fatalf("cumulative usage = %+v, want %+v", usage, want)
	}
	var args strings.Builder
	for i, event := range events {
		if num(event["sequence_number"]) != int64(i) {
			t.Fatalf("unexpected sequence: %v", event)
		}
		if event["type"] == "response.function_call_arguments.delta" {
			args.WriteString(str(event["delta"]))
		}
	}
	last := events[len(events)-1]
	response := obj(last["response"])
	call := firstObject(response["output"])
	if last["type"] != "response.completed" || call["name"] != "clock" || call["call_id"] != "call_1" || call["arguments"] != args.String() || args.String() != `{"city":"Paris"}` {
		t.Fatalf("arguments = %q, response = %v", args.String(), response)
	}
	want.Fields |= UsageTotal // The translated response publishes the computed total.
	if got := ParseUsage(Responses, last); got != want {
		t.Fatalf("usage in completed response = %+v, want %+v", got, want)
	}
}

func TestResponsesToolContinuation(t *testing.T) {
	const input = `data: {"type":"response.completed","response":{"id":"resp_1","status":"completed","output":[{"type":"reasoning","encrypted_content":"opaque"},{"type":"function_call","call_id":"call_1","name":"clock","arguments":"{}"}]}}

`
	c := ForChannel("test-channel")
	events, _ := translatedEvents(t, c, Responses, Chat, input)
	var id string
	for _, event := range events {
		choice := firstObject(event["choices"])
		call := firstObject(obj(choice["delta"])["tool_calls"])
		if call["id"] != nil {
			id = str(call["id"])
		}
	}
	if id == "" {
		t.Fatal("no call ID returned")
	}
	body := asJSON(object{"messages": []object{
		{"role": "assistant", "tool_calls": []object{{"type": "function", "id": id, "function": object{"name": "clock", "arguments": "{}"}}}},
		{"role": "tool", "tool_call_id": id, "content": "noon"},
	}})
	for _, channel := range []string{"test-channel", "other-channel"} {
		next, err := ForChannel(channel).Request(Chat, Responses, "upstream", []byte(body))
		if err != nil {
			t.Fatal(err)
		}
		request, err := decode(next)
		if err != nil {
			t.Fatal(err)
		}
		items := list(request["input"])
		if channel == "test-channel" {
			if firstObject(items)["encrypted_content"] != "opaque" {
				t.Fatalf("lost reasoning continuation in %s", next)
			}
			items = items[1:]
		}
		if len(items) != 2 || obj(items[0])["call_id"] != "call_1" || obj(items[1])["call_id"] != "call_1" {
			t.Fatalf("unexpected tool history in %s", next)
		}
	}
}

func TestGeminiToolUsage(t *testing.T) {
	const input = `{"responseId":"r1","candidates":[{"content":{"parts":[{"functionCall":{"name":"clock","args":{"city":"Paris"}},"thoughtSignature":"opaque"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":8,"cachedContentTokenCount":3,"candidatesTokenCount":4,"thoughtsTokenCount":2,"totalTokenCount":14}}`
	c := ForChannel("test-gemini")
	result, usage, err := c.Response(Gemini, Chat, "alias", []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	want := Usage{Input: 8, Cached: 3, Output: 6, Reasoning: 2, Total: 14, Fields: UsageInput | UsageOutput | UsageCached | UsageReasoning | UsageTotal}
	event, err := decode(result)
	if err != nil {
		t.Fatal(err)
	}
	if usage != want || ParseUsage(Chat, event) != want {
		t.Fatalf("usage = %+v, chat output = %s", usage, result)
	}
	choice := firstObject(event["choices"])
	message := obj(choice["message"])
	id := str(firstObject(message["tool_calls"])["id"])
	if choice["finish_reason"] != "tool_calls" || id == "" {
		t.Fatalf("unexpected tool call: %s", result)
	}
	body := asJSON(object{"messages": []object{message, {"role": "tool", "tool_call_id": id, "content": "noon"}}})
	next, err := c.Request(Chat, Gemini, "upstream", []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	request, err := decode(next)
	if err != nil {
		t.Fatal(err)
	}
	turns := list(request["contents"])
	if len(turns) != 2 {
		t.Fatalf("tool history: %s", next)
	}
	call := firstObject(obj(turns[0])["parts"])
	response := obj(firstObject(obj(turns[1])["parts"])["functionResponse"])
	if call["thoughtSignature"] != "opaque" || response["name"] != "clock" || response["id"] != obj(call["functionCall"])["id"] {
		t.Fatalf("unexpected tool replay: %s", next)
	}
}
