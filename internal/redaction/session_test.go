package redaction

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

func TestJSONRoundTrip(t *testing.T) {
	service := New(nil, make([]byte, 32), nil)
	cfg := defaultConfig()
	cfg.Words = []string{"orchid"}
	d := service.newSession(cfg)
	body := []byte(`{"model":"orchid","messages":[{"content":"orchid"},{"type":"thinking","signature":"valid","thinking":"orchid"}],
 "tools":[{"name":"orchid","description":"orchid","parameters":{"enum":["orchid"]}}],
 "output":[{"type":"function_call","arguments":"{\"password\":\"top\\\"secret\",\"name\":\"orchid\"}"}],"seed":9007199254740993}`)
	obj, err := httpapi.DecodeObject(body)
	if err != nil {
		t.Fatal(err)
	}
	masked, err := json.Marshal(d.walk(obj, walkPath{}, false))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(masked), "orchid") != 4 || strings.Contains(string(masked), "secret") || len(d.hits) != 2 {
		t.Fatalf("bad masking: %s", masked)
	}
	restored := d.RestoreJSON(masked)
	if strings.Contains(string(restored), "{{") || !strings.Contains(string(restored), "9007199254740993") {
		t.Fatalf("bad restoration: %s", restored)
	}
	var reply struct{ Output []struct{ Arguments string } }
	if json.Unmarshal(restored, &reply) != nil {
		t.Fatal("invalid restored response")
	}
	var args map[string]string
	if json.Unmarshal([]byte(reply.Output[0].Arguments), &args) != nil || args["password"] != `top"secret` || args["name"] != "orchid" {
		t.Fatal("escaped tool arguments did not round trip")
	}
	service.comparisons.remember("first", "session", d)
	for _, other := range []sessionKey{{"second", "session", 0}, {"first", "other", 0}, {"first", "session", 1}} {
		if len(service.comparisons.bindings(other.client, other.session, other.revision)) != 0 {
			t.Fatal("unexpected cross-session restoration")
		}
	}
	if len(service.comparisons.bindings("first", "session", 0)) != 2 {
		t.Fatal("missing same-session bindings")
	}
}

func TestStreamSplitPlaceholders(t *testing.T) {
	d := New(nil, make([]byte, 32), nil).newSession(defaultConfig())
	tag := d.record("TERM", "orchid")
	event := func(index, part string) string {
		return `data: {"choices":[{"index":` + index + `,"delta":{"content":"` + part + `"}}]}` + "\r\n\r\n"
	}
	for i := 1; i < len(tag); i++ {
		data := event("0", tag[:i]) + event("0", tag[i:]) + "data: [DONE]\n\n"
		var out bytes.Buffer
		for _, b := range []byte(data) {
			out.Write(d.RestoreSSE([]byte{b}))
		}
		out.Write(d.RestoreSSE(nil))
		if !strings.Contains(out.String(), "orchid") || !strings.HasSuffix(out.String(), "data: [DONE]\n\n") {
			t.Fatalf("failed at split %d: %s", i, out.String())
		}
	}
	if len(d.restored) != 1 {
		t.Fatal("duplicate restoration count")
	}
	cross := event("0", tag[:8]) + event("1", tag[8:])
	if strings.Contains(string(d.RestoreSSE([]byte(cross))), "orchid") {
		t.Fatal("joined distinct choices")
	}
	errors := `event: error` + "\n" + `data: {"error":{"message":"` + tag + `"}}` + "\n\n"
	if string(d.RestoreSSE([]byte(errors))) != errors {
		t.Fatal("error responses must not disclose original values")
	}
}

func TestBlockAndWarn(t *testing.T) {
	cfg := defaultConfig()
	cfg.Words = []string{"orchid"}
	cfg.Actions["TERM"] = "warn"
	cfg.Actions["PASSWORD"] = "block"
	d := New(nil, make([]byte, 32), nil).newSession(cfg)
	if d.maskText("orchid", "") != "orchid" || len(d.bindings) > 0 {
		t.Fatal("warning was masked or cached")
	}
	d.walk(fields{"password": "secret value"}, walkPath{}, false)
	if !d.Blocked {
		t.Fatal("password not blocked")
	}
}
