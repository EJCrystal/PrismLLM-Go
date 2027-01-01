package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/detection"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/gorilla/websocket"
)

// nativeProbeFixture leaves managed settings unconfigured so accidental rewriting fails.
func nativeProbeFixture(t *testing.T, endpoint, p, transport string) (*Server, detection.Probe) {
	t.Helper()
	vault, err := credential.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	ciphertext, nonce, err := vault.Seal("probe-secret", "")
	if err != nil {
		t.Fatal(err)
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.Proxy = nil
	t.Cleanup(tr.CloseIdleConnections)
	s := &Server{vault: vault, transport: tr}
	probe := detection.Probe{
		Target: detection.Target{Channel: channel.Channel{BaseURL: "https://unused.invalid", ProtocolBaseURLs: map[string]string{p: endpoint},
			RequestPassthrough: true, ResponsesWebSocket: true, AuthType: "bearer",
			RequestPassthroughHeaders: []string{"cookie", "x-admin-secret"},
			RequestOverrides:          fields{"common": fields{"instructions": "never-send", "max_tokens": 9999}}},
			Key: channel.Key{Ciphertext: ciphertext, Nonce: nonce}, Model: "probe-model", Protocol: p},
		Prompt: "fixed prompt", TokenLimit: 128, Timeout: 6 * time.Second, Transport: transport,
	}
	return s, probe
}

func TestNativeHTTPConnectivity(t *testing.T) {
	for _, test := range []struct{ protocol, path, authHeader, response string }{
		{protocol.Chat, "/chat/completions", "Authorization", `{"model":"reported","choices":[{"message":{"content":"hello"}}],"usage":{"prompt_tokens":3,"completion_tokens":2}}`},
		{protocol.Messages, "/messages", "X-Api-Key", `{"model":"reported","content":[{"type":"text","text":"hello"}],"usage":{"input_tokens":3,"output_tokens":2}}`},
		{protocol.Gemini, "/models/probe-model:generateContent", "X-Goog-Api-Key", `{"modelVersion":"reported","candidates":[{"content":{"parts":[{"text":"hello"}]}}],"usageMetadata":{"promptTokenCount":3,"candidatesTokenCount":2}}`},
		{protocol.Responses, "/responses", "Authorization", "data: {\"type\":\"response.output_text.delta\",\"delta\":\"hello\"}\n\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"r1\",\"model\":\"reported\",\"status\":\"completed\",\"usage\":{\"input_tokens\":3,\"output_tokens\":2}}}\n\n"},
	} {
		t.Run(test.protocol, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != test.path || r.Method != http.MethodPost || r.Header.Get("Cookie") != "" || r.Header.Get("X-Admin-Secret") != "" {
					t.Errorf("unexpected native request: %s %s headers=%v", r.Method, r.URL.Path, r.Header)
				}
				secret := "probe-secret"
				if test.authHeader == "Authorization" {
					secret = "Bearer " + secret
				}
				if r.Header.Get(test.authHeader) != secret || test.protocol == protocol.Messages && r.Header.Get("Anthropic-Version") != defaultAnthropicVersion {
					t.Errorf("missing native auth/version: %v", r.Header)
				}
				raw, _ := io.ReadAll(r.Body)
				var request fields
				if json.Unmarshal(raw, &request) != nil || !strings.Contains(string(raw), "fixed prompt") || strings.Contains(string(raw), "never-send") {
					t.Errorf("invalid native body: %s", raw)
				}
				budget := request["max_tokens"]
				if test.protocol == protocol.Responses {
					budget = request["max_output_tokens"]
					if request["stream"] != true || request["store"] != false {
						t.Errorf("invalid Responses policy: %s", raw)
					}
				} else if test.protocol == protocol.Gemini {
					budget = request["generationConfig"].(fields)["maxOutputTokens"]
				}
				if budget != float64(128) {
					t.Errorf("native budget = %v", budget)
				}
				_, _ = io.WriteString(w, test.response)
			}))
			defer upstream.Close()
			s, probe := nativeProbeFixture(t, upstream.URL, test.protocol, "http")
			if test.protocol == protocol.Messages {
				probe.Channel.AuthType = "anthropic"
			} else if test.protocol == protocol.Gemini {
				probe.Channel.AuthType = "google"
			}
			result := s.checkModel(t.Context(), probe)
			if result.Failure != "" || result.Status != 200 || result.Text != "hello" || result.Reported != "reported" || result.Usage.Input != 3 || result.Usage.Output != 2 {
				t.Fatalf("native result = %+v", result)
			}
		})
	}
}

func TestNativeHTTPRejectsInvalidSuccess(t *testing.T) {
	for _, test := range []struct {
		name, p, response string
		wantSuccess       bool
	}{
		{"empty-chat", protocol.Chat, `{}`, false},
		{"refusal", protocol.Chat, `{"choices":[{"message":{"refusal":"unable"}}]}`, true},
		{"error", protocol.Messages, `{"error":{"message":"denied"},"content":[{"text":"hello"}]}`, false},
		{"empty-messages", protocol.Messages, `{"content":[]}`, false},
		{"empty-gemini", protocol.Gemini, `{"candidates":[]}`, false},
		{"responses-json", protocol.Responses, `{"status":"completed","output_text":"hello"}`, false},
		{"truncated", protocol.Responses, "data: {\"type\":\"response.output_text.delta\",\"delta\":\"hello\"}\n\ndata: [DONE]\n\n", false},
		{"failed", protocol.Responses, "data: {\"type\":\"response.failed\",\"response\":{\"status\":\"failed\"}}\n\n", false},
		{"incomplete", protocol.Responses, "data: {\"type\":\"response.incomplete\",\"response\":{\"status\":\"incomplete\"}}\n\n", false},
		{"empty-terminal", protocol.Responses, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\"}}\n\n", false},
		{"typed-output", protocol.Responses, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"output\":[{\"type\":\"function_call\"}]}}\n\n", true},
		{"known-zero-usage", protocol.Responses, "data: {\"type\":\"response.completed\",\"response\":{\"status\":\"completed\",\"usage\":{\"output_tokens\":0}}}\n\n", true},
		{"oversized", protocol.Chat, strings.Repeat("x", 1<<20+1), false},
	} {
		t.Run(test.name, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, test.response) }))
			defer upstream.Close()
			s, probe := nativeProbeFixture(t, upstream.URL, test.p, "http")
			result := s.checkModel(t.Context(), probe)
			if (result.Failure == "") != test.wantSuccess {
				t.Fatalf("native result = %+v, want success=%v", result, test.wantSuccess)
			}
		})
	}
}

func nativeSocketServer(t *testing.T, serve func(*websocket.Conn)) *httptest.Server {
	t.Helper()
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/responses" || r.Header.Get("Authorization") != "Bearer probe-secret" || r.Header.Get("OpenAI-Beta") != "responses_websockets=2026-02-06" || r.Header.Get("Cookie") != "" {
			t.Errorf("invalid WebSocket handshake: %s %v", r.URL.Path, r.Header)
		}
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(8 * time.Second))
		serve(conn)
	}))
	t.Cleanup(upstream.Close)
	return upstream
}

func nativeSocketRead(t *testing.T, conn *websocket.Conn) fields {
	t.Helper()
	var object fields
	if err := conn.ReadJSON(&object); err != nil {
		t.Errorf("read native request: %v", err)
	}
	return object
}

func nativeSocketCompleted(conn *websocket.Conn, id, text string) {
	_ = conn.WriteJSON(fields{"type": "response.created", "response": fields{"id": id}})
	_ = conn.WriteJSON(fields{"type": "response.completed", "response": fields{"id": id, "status": "completed", "model": "reported",
		"output": []fields{{"type": "message", "content": []fields{{"type": "output_text", "text": text}}}}, "usage": fields{"input_tokens": 3, "output_tokens": 2}}})
}

func TestNativeSocketConnectivity(t *testing.T) {
	upstream := nativeSocketServer(t, func(conn *websocket.Conn) {
		create := nativeSocketRead(t, conn)
		if create["type"] != "response.create" || create["stream"] != nil || create["max_output_tokens"] != float64(128) || create["store"] != false {
			t.Errorf("invalid response.create: %v", create)
		}
		nativeSocketCompleted(conn, "r1", "hello")
	})
	s, probe := nativeProbeFixture(t, upstream.URL, protocol.Responses, "websocket")
	result := s.checkModel(t.Context(), probe)
	if result.Failure != "" || result.Status != 101 || result.Text != "hello" || result.Usage.Total != 5 || result.Reported != "reported" {
		t.Fatalf("native socket result = %+v", result)
	}
}

func TestNativeSocketFullSession(t *testing.T) {
	for _, cancelMode := range []string{"cancelled", "wrong-id", "completed"} {
		t.Run(cancelMode, func(t *testing.T) {
			upstream := nativeSocketServer(t, func(conn *websocket.Conn) {
				_ = nativeSocketRead(t, conn)
				nativeSocketCompleted(conn, "r1", "first")
				started := time.Now()
				tool := nativeSocketRead(t, conn)
				if time.Since(started) < 1800*time.Millisecond || tool["previous_response_id"] != "r1" || tool["tool_choice"] != "required" || tool["parallel_tool_calls"] != false {
					t.Errorf("invalid continuation: %v", tool)
				}
				tools, _ := tool["tools"].([]any)
				if len(tools) != 1 || tools[0].(fields)["name"] != "prism_probe" {
					t.Errorf("unexpected probe tool: %v", tools)
				}
				_ = conn.WriteJSON(fields{"type": "response.completed", "response": fields{"id": "r2", "status": "completed", "output": []fields{
					{"type": "function_call", "name": "prism_probe", "call_id": "call1", "arguments": "ignored instructions"}}}})
				output := nativeSocketRead(t, conn)
				items, _ := output["input"].([]any)
				if output["previous_response_id"] != "r2" || len(items) != 1 || items[0].(fields)["output"] != "OK" || items[0].(fields)["call_id"] != "call1" || items[0].(fields)["type"] != "function_call_output" {
					t.Errorf("invalid fixed tool result: %v", output)
				}
				nativeSocketCompleted(conn, "r3", "third")
				final := nativeSocketRead(t, conn)
				if final["type"] != "response.create" || final["input"] != "Count from 1 to 100." {
					t.Errorf("invalid cancellation request: %v", final)
				}
				_ = conn.WriteJSON(fields{"type": "response.created", "response": fields{"id": "r4"}})
				cancel := nativeSocketRead(t, conn)
				if cancel["type"] != "response.cancel" || cancel["response_id"] != "r4" {
					t.Errorf("invalid response.cancel: %v", cancel)
				}
				id, typ, status := "r4", "response.cancelled", "cancelled"
				if cancelMode == "wrong-id" {
					id = "other"
				} else if cancelMode == "completed" {
					typ = "response.completed"
					status = "completed"
				}
				_ = conn.WriteJSON(fields{"type": typ, "response": fields{"id": id, "status": status, "output_text": "hello"}})
			})
			s, probe := nativeProbeFixture(t, upstream.URL, protocol.Responses, "websocket_session")
			result := s.checkModel(t.Context(), probe)
			if cancelMode != "cancelled" {
				if !strings.Contains(result.Failure, "主动取消") {
					t.Fatalf("invalid cancel terminal accepted: %+v", result)
				}
			} else if result.Failure != "" || result.Text != "first" || result.Usage.Total != 5 || result.Status != 101 {
				t.Fatalf("full session result = %+v", result)
			}
		})
	}
}

func TestNativeSocketRejectsInvalidEvents(t *testing.T) {
	for _, test := range []struct{ name, frame string }{
		{"failure", `{"type":"response.failed","response":{"status":"failed"}}`},
		{"incomplete", `{"type":"response.incomplete","response":{"status":"incomplete"}}`},
		{"unexpected-cancel", `{"type":"response.cancelled","response":{"status":"cancelled","id":"r1"}}`},
		{"mismatched-id", `{"type":"response.completed","response":{"id":"other","output_text":"hello"}}`},
		{"duplicate-created", `{"type":"response.created","response":{"id":"r1"}}`},
		{"empty-success", `{"type":"response.completed","response":{"id":"r1"}}`},
		{"malformed", "{"},
		{"non-object", "[]"},
		{"oversized", `{"type":"response.output_text.delta","delta":"` + strings.Repeat("x", 1<<20) + `"}`},
	} {
		t.Run(test.name, func(t *testing.T) {
			upstream := nativeSocketServer(t, func(conn *websocket.Conn) {
				_ = nativeSocketRead(t, conn)
				_ = conn.WriteJSON(fields{"type": "response.created", "response": fields{"id": "r1"}})
				_ = conn.WriteMessage(websocket.TextMessage, []byte(test.frame))
			})
			s, probe := nativeProbeFixture(t, upstream.URL, protocol.Responses, "websocket")
			if result := s.checkModel(t.Context(), probe); result.Failure == "" || !strings.Contains(result.Failure, "单轮生成") {
				t.Fatalf("invalid event accepted: %+v", result)
			}
		})
	}
}

func TestNativeSocketTotalLimitAndCancellation(t *testing.T) {
	t.Run("total-limit", func(t *testing.T) {
		upstream := nativeSocketServer(t, func(conn *websocket.Conn) {
			_ = nativeSocketRead(t, conn)
			for range 5 {
				if conn.WriteJSON(fields{"type": "response.output_text.delta", "delta": strings.Repeat("x", 900000)}) != nil {
					return
				}
			}
		})
		s, probe := nativeProbeFixture(t, upstream.URL, protocol.Responses, "websocket")
		if result := s.checkModel(t.Context(), probe); result.Failure == "" {
			t.Fatalf("oversized session accepted: %+v", result)
		}
	})
	t.Run("cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		defer cancel()
		upstream := nativeSocketServer(t, func(conn *websocket.Conn) {
			_ = nativeSocketRead(t, conn)
			cancel()
			_, _, _ = conn.ReadMessage()
		})
		s, probe := nativeProbeFixture(t, upstream.URL, protocol.Responses, "websocket")
		start := time.Now()
		result := s.checkModel(ctx, probe)
		if !strings.Contains(result.Failure, "已取消") || time.Since(start) > time.Second {
			t.Fatalf("cancellation did not interrupt socket: %+v", result)
		}
	})
	t.Run("handshake", func(t *testing.T) {
		upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }))
		defer upstream.Close()
		s, probe := nativeProbeFixture(t, upstream.URL, protocol.Responses, "websocket")
		if result := s.checkModel(t.Context(), probe); result.Status != 403 || result.Failure != "WebSocket 握手失败" {
			t.Fatalf("handshake status lost: %+v", result)
		}
	})
}

func TestNativeConnectivityTransportAPI(t *testing.T) {
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	s, g := testAdminHandlers(t)
	observed := make(chan fields, 2)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "" || r.Header.Get("X-Admin-Secret") != "" {
			t.Error("administrator headers reached upstream")
		}
		var request fields
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		observed <- request
		_, _ = io.WriteString(w, `{"choices":[{"message":{"content":"hello"}}]}`)
	}))
	defer upstream.Close()
	if _, err := s.db.ExecContext(t.Context(), `insert into upstream_request_settings(id,overrides,updated_at) values(1,'{"body":{"temperature":0.25,"max_tokens":32}}',1)
		on conflict(id) do update set overrides=excluded.overrides`); err != nil {
		t.Fatal(err)
	}
	for _, passthrough := range []bool{false, true} {
		created := g.create("channels", fields{"name": fmt.Sprintf("transport-%v", passthrough), "baseUrl": upstream.URL, "credential": "probe-secret", "models": []string{"probe-model"},
			"protocols": []string{protocol.Chat, protocol.Responses}, "requestPassthrough": passthrough, "enabled": true})
		id := created["id"].(string)
		// Omitting transport must select HTTP, including native channels.
		body, _ := json.Marshal(fields{"model": "probe-model", "protocol": protocol.Chat, "prompt": "fixed prompt"})
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, g.url+"/admin/api/channels/"+id+"/model-test", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Cookie", "admin-session=never-send")
		req.Header.Set("X-Admin-Secret", "never-send")
		res, err := g.client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var result fields
		err = json.NewDecoder(res.Body).Decode(&result)
		res.Body.Close()
		if err != nil || res.StatusCode != 200 || result["success"] != true {
			t.Fatalf("HTTP default failed: %v, status=%d, err=%v", result, res.StatusCode, err)
		}
		request := <-observed
		if passthrough {
			if request["max_tokens"] != float64(128) || request["temperature"] != nil {
				t.Fatalf("managed settings leaked into native test: %v", request)
			}
		} else if request["max_tokens"] != float64(32) || request["temperature"] != 0.25 {
			t.Fatalf("managed test lost configured overrides: %v", request)
		}
		for _, transport := range []string{"invalid", "websocket", "websocket_session"} {
			failure := g.adminObject("POST", "channels/"+id+"/model-test", fields{"model": "probe-model", "protocol": protocol.Responses, "transport": transport}, 400)
			errorBody, _ := failure["error"].(fields)
			if errorBody["code"] != "invalid_test_transport" {
				t.Fatalf("unexpected transport error: %v", failure)
			}
		}
	}
	ws := nativeSocketServer(t, func(conn *websocket.Conn) {
		_ = nativeSocketRead(t, conn)
		nativeSocketCompleted(conn, "r1", "hello")
	})
	created := g.create("channels", fields{"name": "native-ws", "baseUrl": ws.URL, "credential": "probe-secret", "models": []string{"probe-model"},
		"protocols": []string{protocol.Chat, protocol.Responses}, "requestPassthrough": true, "responsesWebSocket": true, "enabled": true})
	id := created["id"].(string)
	result := g.adminObject("POST", "channels/"+id+"/model-test", fields{"model": "probe-model", "protocol": protocol.Responses, "transport": "websocket"}, 200)
	if result["success"] != true || result["statusCode"] != float64(101) {
		t.Fatalf("WebSocket transport was not dispatched: %v", result)
	}
	g.adminObject("POST", "channels/"+id+"/model-test", fields{"model": "probe-model", "protocol": protocol.Chat, "transport": "websocket"}, 400)
}
