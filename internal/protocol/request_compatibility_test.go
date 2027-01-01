package protocol

import (
	"strings"
	"testing"
)

func convertedRequest(t *testing.T, from, to, model, input string) object {
	t.Helper()
	raw, err := Request(from, to, model, []byte(input))
	if err != nil {
		t.Fatal(err)
	}
	value, err := decode(raw)
	if err != nil {
		t.Fatal(err)
	}
	return value
}

func TestConvertedRequestExtensions(t *testing.T) {
	const input = `{"messages":[{"role":"user","content":"hello"}],"output_config":{"effort":"high"},"context_management":{"edits":[]},"thinking":{"budget_tokens":1024}}`
	chat := convertedRequest(t, Messages, Chat, "m", input)
	responses := convertedRequest(t, Messages, Responses, "m", input)
	if chat["reasoning_effort"] != "high" || obj(responses["reasoning"])["effort"] != "high" || responses["context_management"] != nil || responses["output_config"] != nil {
		t.Fatalf("unexpected converted requests: %v %v", chat, responses)
	}
	for _, target := range []string{Chat, Messages, Gemini} {
		request := convertedRequest(t, Responses, target, "m", `{"input":"hello","include":["reasoning.encrypted_content","message.output_tokens"]}`)
		if request["include"] != nil {
			t.Fatalf("unexpected include for %s", target)
		}
	}
}

func TestGeminiHistorySignatures(t *testing.T) {
	const input = `{"messages":[{"role":"assistant","content":[{"type":"thinking","thinking":"history"},{"type":"tool_use","id":"id1","name":"foo"},{"type":"tool_use","id":"id2","name":"bar"}]}],"thinking":{"budget_tokens":4096}}`
	history := func(model, request string) ([]any, object) {
		t.Helper()
		out := convertedRequest(t, Messages, Gemini, model, request)
		blocks := list(firstObject(out["contents"])["parts"])
		if len(blocks) != 3 {
			t.Fatalf("unexpected history %v", out)
		}
		return blocks, obj(out["generationConfig"])
	}
	parts, cfg := history("gemini", input)
	if obj(parts[1])["thoughtSignature"] != "skip_thought_signature_validator" || obj(parts[2])["thoughtSignature"] != nil || cfg["thinkingConfig"] == nil {
		t.Fatalf("unsigned parallel calls: %v %v", parts, cfg)
	}
	parts, cfg = history("Claude-Sonnet", input)
	if obj(parts[0])["thought"] != nil || obj(parts[0])["text"] != "history" || obj(parts[1])["thoughtSignature"] != nil || cfg["thinkingConfig"] != nil {
		t.Fatalf("unsigned Claude replay: %v %v", parts, cfg)
	}
	signed := strings.Replace(input, `"thinking":"history"`, `"thinking":"history","signature":"signed"`, 1)
	parts, cfg = history("claude", signed)
	if obj(parts[0])["thoughtSignature"] != "signed" || cfg["thinkingConfig"] == nil {
		t.Fatalf("signed Claude replay: %v %v", parts, cfg)
	}
}

func TestGeminiSettings(t *testing.T) {
	const input = `{"contents":"hello","generationConfig":{"thinkingConfig":{"thinkingBudget":12000}},"toolConfig":{"functionCallingConfig":{"mode":"ANY","allowedFunctionNames":["foo","bar"]}}}`
	chat := convertedRequest(t, Gemini, Chat, "m", input)
	responses := convertedRequest(t, Gemini, Responses, "m", input)
	if chat["reasoning_effort"] != "max" || obj(responses["reasoning"])["effort"] != "max" || obj(obj(chat["tool_choice"])["function"])["name"] != "foo" || obj(responses["tool_choice"])["name"] != "foo" {
		t.Fatalf("unexpected settings: %v %v", chat, responses)
	}
}

func TestCodexTurnMode(t *testing.T) {
	const header = `{"reasoning_effort":"ultra"}`
	for _, tc := range []struct {
		body        any
		allowHeader bool
		mode        string
	}{
		{nil, true, "ultra"}, {nil, false, "standard"}, {header, false, "ultra"},
		{object{"reasoning_effort": "max"}, true, "standard"},
		{object{"reasoning_effort": "ULTRA"}, false, "ultra"},
		{strings.Repeat(" ", 256<<10) + header, false, "standard"},
	} {
		request := object{"reasoning": object{"effort": "max"}, "client_metadata": object{"x-codex-turn-metadata": tc.body}}
		mode, effort, valid := RequestReasoningWithHeader(request, Responses, header, tc.allowHeader)
		if !valid || mode != tc.mode || effort != "max" {
			t.Fatalf("mode=%q, want %q, effort=%q, valid=%t", mode, tc.mode, effort, valid)
		}
	}
}
