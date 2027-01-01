package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"

	"github.com/EJCrystal/PrismLLM-Go/internal/detection"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
)

// checkNativeModel sends only the fixed administrative sample and saved credential.
// Channel overrides, header profiles and administrator headers are deliberately absent.
func (s *Server) checkNativeModel(ctx context.Context, probe detection.Probe) (result detection.Result) {
	ws := probe.Transport == "websocket" || probe.Transport == "websocket_session"
	phase := "请求"
	if ws {
		phase = "握手"
	}
	result.Failure = "连接失败或上游响应格式无效（" + phase + "）"
	defer func() {
		if ctx.Err() == context.DeadlineExceeded {
			result.Failure = "渠道测试超时（" + phase + "）"
		} else if ctx.Err() != nil {
			result.Failure = "渠道测试已取消（" + phase + "）"
		}
	}()
	if probe.Transport != "http" && !ws || ws && (probe.Protocol != protocol.Responses || !probe.Channel.ResponsesWebSocket) {
		result.Failure = "测试传输方式无效"
		return
	}
	secret, err := s.credential(probe.Key)
	if err != nil {
		return
	}
	headers := http.Header{"Content-Type": {"application/json"}}
	setCredential(headers, upstreamAuthType(probe.Channel, probe.Protocol), secret)
	if probe.Protocol == protocol.Messages {
		headers.Set("Anthropic-Version", defaultAnthropicVersion)
	}
	// Native tests always use the documented 128-token body, independent of overrides.
	probe.TokenLimit = 128
	body := probe.Body()
	if ws {
		headers.Del("Content-Type")
		headers.Set("OpenAI-Beta", "responses_websockets=2026-02-06")
		return s.checkNativeSocket(ctx, probe, headers, body, &phase)
	}
	client, err := s.upstreamClient(ctx, probe.Key.EgressProxyID)
	if err != nil {
		return
	}
	if probe.Key.EgressProxyID != "" {
		defer client.CloseIdleConnections()
	}
	data, err := json.Marshal(body)
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, upstreamURL(probe.Channel, probe.Protocol, probe.Model, false), bytes.NewReader(data))
	if err != nil {
		return
	}
	req.Header = headers
	response, err := client.Do(req)
	if err != nil {
		return
	}
	defer response.Body.Close()
	result.Status = response.StatusCode
	if response.StatusCode/100 != 2 {
		result.Failure = fmt.Sprintf("上游 HTTP %d", response.StatusCode)
		return
	}
	limit := min(1<<20, upstreamBodyLimit())
	raw, err := io.ReadAll(io.LimitReader(response.Body, int64(limit)+1))
	if err != nil || len(raw) > limit {
		result.Failure = "上游响应过大或读取失败"
		return
	}
	var object fields
	if probe.Protocol == protocol.Responses {
		object = nativeResponsesStream(ctx, probe.Model, raw)
	} else {
		object, err = httpapi.DecodeObject(raw)
	}
	if err != nil || !validNativeProbe(probe.Protocol, object) {
		result.Failure = "上游响应未正常完成"
		return
	}
	fillNativeResult(&result, probe.Protocol, object)
	return
}

// nativeResponsesStream retains the first business terminal, including output
// and usage, and rejects a transport EOF or [DONE] without that terminal.
func nativeResponsesStream(ctx context.Context, model string, raw []byte) fields {
	var terminal fields
	var deltas strings.Builder
	observed := &protocol.StreamObservation{
		LineLimit: 1 << 20, NativeEventLimit: 1 << 20,
		ResponsesEvent: func(event map[string]any, outcome protocol.ResponsesOutcome, _ []byte) error {
			if terminal != nil {
				return nil
			}
			if event["type"] == "response.output_text.delta" {
				if text, ok := event["delta"].(string); ok {
					deltas.WriteString(text)
				}
			}
			if outcome.Terminal {
				if outcome.Code != "" {
					terminal = fields{"error": true}
				} else if response, ok := event["response"].(fields); ok {
					terminal = response
				} else {
					terminal = event
				}
			}
			return nil
		},
	}
	_, err := (protocol.Converter{}).ObserveStream(ctx, protocol.Responses, protocol.Responses, model, bytes.NewReader(raw), func([]byte) error { return nil }, observed)
	if err != nil || terminal == nil || !observed.Responses.Terminal || observed.Responses.Code != "" {
		return nil
	}
	if strings.TrimSpace(nativeProbeText(protocol.Responses, terminal)) == "" && deltas.Len() > 0 {
		terminal["output_text"] = deltas.String()
	}
	return terminal
}

// validNativeProbe rejects empty JSON successes and explicit failed terminals.
func validNativeProbe(p string, object fields) bool {
	if object == nil || object["error"] != nil {
		return false
	}
	if p == protocol.Chat {
		if choices, ok := object["choices"].([]any); ok && len(choices) > 0 {
			choice, _ := choices[0].(fields)
			message, _ := choice["message"].(fields)
			if refusal, _ := message["refusal"].(string); strings.TrimSpace(refusal) != "" {
				return true
			}
		}
	}
	if p == protocol.Responses {
		if protocol.ResponsesTerminal(object, false).Code != "" {
			return false
		}
		if protocol.ParseUsage(p, object).Fields != 0 {
			return true
		}
		if output, ok := object["output"].([]any); ok {
			for _, item := range output {
				if object, ok := item.(fields); ok && object["type"] != nil {
					return true
				}
			}
		}
	}
	return strings.TrimSpace(nativeProbeText(p, object)) != ""
}

func nativeProbeText(p string, object fields) string {
	switch p {
	case protocol.Chat:
		if choices, ok := object["choices"].([]any); ok && len(choices) > 0 {
			choice, _ := choices[0].(fields)
			message, _ := choice["message"].(fields)
			return collectProbeText(message["content"])
		}
	case protocol.Responses:
		for _, key := range []string{"output_text", "output", "response"} {
			if text := collectProbeText(object[key]); strings.TrimSpace(text) != "" {
				return text
			}
		}
	case protocol.Messages:
		return collectProbeText(object["content"])
	case protocol.Gemini:
		return collectProbeText(object["candidates"])
	}
	return ""
}

func collectProbeText(value any) string {
	switch value := value.(type) {
	case string:
		return value
	case []any:
		var text strings.Builder
		for _, item := range value {
			text.WriteString(collectProbeText(item))
		}
		return text.String()
	case fields:
		for _, key := range []string{"text", "content", "parts"} {
			if text := collectProbeText(value[key]); strings.TrimSpace(text) != "" {
				return text
			}
		}
	}
	return ""
}

func fillNativeResult(result *detection.Result, p string, object fields) {
	result.Failure = ""
	result.Text = httpapi.Clip(nativeProbeText(p, object), 4096)
	result.Usage = protocol.ParseUsage(p, object)
	reported, _ := object["model"].(string)
	if p == protocol.Gemini {
		reported, _ = object["modelVersion"].(string)
	}
	result.Reported = httpapi.Clip(reported, 200)
}
