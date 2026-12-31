package protocol

import (
	"strings"
	"testing"
)

func TestParseUsagePresence(t *testing.T) {
	for _, tt := range []struct {
		name, protocol, body string
		want                 Usage
	}{
		{"fallback responses usage", Responses, `{"response":{"model":"m"},"usage":{"input_tokens":5}}`, Usage{Input: 5, Total: 5, Fields: UsageInput}},
		{"fallback responses invalid nested", Responses, `{"response":{"usage":[]},"usage":{"total_tokens":7}}`, Usage{Total: 7, Fields: UsageTotal}},
		{"prefer nested responses usage", Responses, `{"response":{"usage":{"input_tokens":5,"total_tokens":0}},"usage":{"total_tokens":7}}`, Usage{Input: 5, Fields: UsageInput | UsageTotal}},
		{"empty nested usage wins", Responses, `{"response":{"usage":{}},"usage":{"total_tokens":7}}`, Usage{}},
		{"report chat zero", Chat, `{"usage":{"prompt_tokens":"0","prompt_tokens_details":{"cached_tokens":0}}}`, Usage{Total: 0, Fields: UsageInput | UsageCached}},
		{"omit unrecognized usage", Chat, `{"usage":{"prompt_tokens":null,"completion_tokens":"invalid","other":5}}`, Usage{}},
		{"messages cache contributes input", Messages, `{"usage":{"cache_creation_input_tokens":3,"output_tokens":2}}`, Usage{Input: 3, Output: 2, CacheWrite: 3, Total: 5, Fields: UsageInput | UsageOutput | UsageCacheWrite | UsageTotal}},
		{"gemini thoughts contribute output", Gemini, `{"usageMetadata":{"thoughtsTokenCount":3}}`, Usage{Output: 3, Reasoning: 3, Total: 3, Fields: UsageOutput | UsageReasoning}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			event, err := decode([]byte(tt.body))
			if err != nil {
				t.Fatal(err)
			}
			if got := ParseUsage(tt.protocol, event); got != tt.want {
				t.Fatalf("parsed usage = %+v, want %+v", got, tt.want)
			}
			_, got, err := Response(tt.protocol, tt.protocol, "alias", []byte(tt.body))
			if err != nil || got != tt.want {
				t.Fatalf("response usage = %+v (%v), want %+v", got, err, tt.want)
			}
		})
	}
}

func TestResponsesUsageObserver(t *testing.T) {
	var observer UsageObserver
	for _, tt := range []struct {
		body string
		want Usage
	}{
		{`{"response":{"usage":{"input_tokens":8,"input_tokens_details":{"cached_tokens":3,"cache_write_tokens":2}}}}`, Usage{Input: 8, Cached: 3, CacheWrite: 2, Total: 8, Fields: UsageInput | UsageCached | UsageCacheWrite}},
		{`{"response":{"model":"m"},"usage":{"output_tokens":4,"prompt_cache_hit_tokens":0}}`, Usage{Input: 8, Cached: 0, CacheWrite: 2, Output: 4, Total: 12, Fields: UsageInput | UsageCached | UsageCacheWrite | UsageOutput}},
		{`{"response":{"usage":{"total_tokens":0,"output_tokens":null}}}`, Usage{Input: 8, Cached: 0, CacheWrite: 2, Output: 4, Total: 0, Fields: UsageInput | UsageCached | UsageCacheWrite | UsageOutput | UsageTotal}},
	} {
		event, err := decode([]byte(tt.body))
		if err != nil {
			t.Fatal(err)
		}
		if got := observer.Observe(Responses, event); got != tt.want {
			t.Fatalf("after %s usage = %+v, want %+v", tt.body, got, tt.want)
		}
	}
}

func TestTranslatedUsageZeroDetails(t *testing.T) {
	const body = `{"choices":[{"message":{"role":"assistant","content":"hi"},"finish_reason":"stop"}],"usage":{"prompt_tokens":3,"completion_tokens_details":{"reasoning_tokens":0},"prompt_tokens_details":{"cached_tokens":0,"cache_write_tokens":0}}}`
	data, _, err := Response(Chat, Responses, "alias", []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	const details = `"input_tokens_details":{"cache_write_tokens":0,"cached_tokens":0}`
	if !strings.Contains(string(data), details) {
		t.Fatalf("explicit zero usage details missing from %s", data)
	}
}

func TestGeminiStreamSplitUsage(t *testing.T) {
	const input = "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hi\"}]}}],\"usageMetadata\":{\"candidatesTokenCount\":5}}\n\n" +
		"data: {\"candidates\":[{\"finishReason\":\"STOP\"}],\"usageMetadata\":{\"thoughtsTokenCount\":2}}\n\n"
	events, observed := translatedEvents(t, Converter{}, Gemini, Chat, input)
	if observed.Output != 2 || observed.Reasoning != 2 {
		t.Fatalf("accounting usage = %+v", observed)
	}
	var wire Usage
	for _, event := range events {
		if reported := ParseUsage(Chat, event); reported.Fields != 0 {
			wire = reported
		}
	}
	if wire.Output != 7 || wire.Reasoning != 2 {
		t.Fatalf("translated usage = %+v", wire)
	}
}
