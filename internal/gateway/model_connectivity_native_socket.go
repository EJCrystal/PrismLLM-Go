package gateway

import (
	"context"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/detection"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/gorilla/websocket"
)

var errNativeProbe = errors.New("invalid native probe response")

// checkNativeSocket uses a private connection without data-plane session counters.
func (s *Server) checkNativeSocket(ctx context.Context, probe detection.Probe, headers http.Header, body fields, phase *string) (result detection.Result) {
	result.Failure = "WebSocket 握手失败"
	dialer := websocket.Dialer{HandshakeTimeout: config.Milliseconds("CONNECT_TIMEOUT_MS", 30000)}
	if probe.Key.EgressProxyID != "" {
		proxy, err := s.proxyURL(ctx, probe.Key.EgressProxyID)
		if err != nil {
			return
		}
		dialer.Proxy = http.ProxyURL(proxy)
	}
	target, err := url.Parse(upstreamURL(probe.Channel, protocol.Responses, probe.Model, false))
	if err != nil {
		return
	}
	switch target.Scheme {
	case "https":
		target.Scheme = "wss"
	case "http":
		target.Scheme = "ws"
	default:
		return
	}
	conn, response, err := dialer.DialContext(ctx, target.String(), headers)
	if response != nil {
		result.Status = response.StatusCode
		if response.Body != nil {
			defer response.Body.Close()
		}
	}
	if err != nil {
		return
	}
	defer conn.Close()
	result.Status = http.StatusSwitchingProtocols
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	conn.SetReadLimit(int64(min(1<<20, upstreamBodyLimit())))
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetReadDeadline(deadline)
		_ = conn.SetWriteDeadline(deadline)
	}
	create := maps.Clone(body)
	delete(create, "stream")
	create["type"] = "response.create"
	object, err := nativeProbeSession(ctx, conn, create, probe.Transport == "websocket_session", phase)
	if err != nil {
		result.Failure = "WebSocket 检测失败（" + *phase + "）"
		return
	}
	fillNativeResult(&result, protocol.Responses, object)
	return
}

// nativeProbeSession exercises fixed tool output and cancellation without executing
// any upstream instructions. It returns only the first turn's response and usage.
func nativeProbeSession(ctx context.Context, conn *websocket.Conn, create fields, full bool, phase *string) (fields, error) {
	remaining := 4 << 20
	turn := func(request fields, cancel bool) (fields, error) {
		if err := conn.WriteJSON(request); err != nil {
			return nil, err
		}
		id := ""
		for {
			kind, raw, err := conn.ReadMessage()
			if err != nil {
				return nil, err
			}
			remaining -= len(raw)
			if remaining < 0 || kind != websocket.TextMessage || !utf8.Valid(raw) {
				return nil, errNativeProbe
			}
			frame, err := httpapi.DecodeObject(raw)
			if err != nil {
				return nil, errNativeProbe
			}
			typ, _ := frame["type"].(string)
			if typ == "" {
				return nil, errNativeProbe
			}
			response, _ := frame["response"].(fields)
			outcome := protocol.ResponsesTerminal(frame, true)
			if !outcome.Terminal {
				if typ != "response.created" {
					continue
				}
				created := nativeProbeID(response, "id")
				if id != "" || created == "" {
					return nil, errNativeProbe
				}
				id = created
				if cancel {
					if err := conn.WriteJSON(fields{"type": "response.cancel", "response_id": id}); err != nil {
						return nil, err
					}
				}
				continue
			}
			if outcome.Code == "responses_cancelled" {
				if !cancel || id == "" || nativeProbeID(response, "id") != id {
					return nil, errNativeProbe
				}
				return response, nil
			}
			if outcome.Code != "" || cancel || response == nil || id != "" && nativeProbeID(response, "id") != id || !validNativeProbe(protocol.Responses, response) {
				return nil, errNativeProbe
			}
			return response, nil
		}
	}
	*phase = "单轮生成"
	first, err := turn(create, false)
	if err != nil || !full {
		return first, err
	}
	if strings.TrimSpace(nativeProbeText(protocol.Responses, first)) == "" || nativeProbeID(first, "id") == "" {
		return nil, errNativeProbe
	}
	*phase = "空闲后续接与工具调用"
	timer := time.NewTimer(2 * time.Second)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
	}
	toolRequest := maps.Clone(create)
	toolRequest["previous_response_id"] = nativeProbeID(first, "id")
	toolRequest["input"] = "Call prism_probe once."
	toolRequest["tool_choice"] = "required"
	toolRequest["parallel_tool_calls"] = false
	toolRequest["tools"] = []fields{{"type": "function", "name": "prism_probe", "parameters": fields{"type": "object", "properties": fields{}}}}
	tool, err := turn(toolRequest, false)
	if err != nil {
		return nil, err
	}
	var call fields
	if output, ok := tool["output"].([]any); ok {
		for _, item := range output {
			entry, _ := item.(fields)
			if entry["type"] == "function_call" && entry["name"] == "prism_probe" {
				if call != nil {
					return nil, errNativeProbe
				}
				call = entry
			}
		}
	}
	if nativeProbeID(call, "call_id") == "" || nativeProbeID(tool, "id") == "" {
		return nil, errNativeProbe
	}
	*phase = "工具结果回传"
	toolOutput := maps.Clone(create)
	toolOutput["previous_response_id"] = nativeProbeID(tool, "id")
	toolOutput["input"] = []fields{{"type": "function_call_output", "call_id": nativeProbeID(call, "call_id"), "output": "OK"}}
	if _, err := turn(toolOutput, false); err != nil {
		return nil, err
	}
	*phase = "主动取消"
	cancelRequest := maps.Clone(create)
	cancelRequest["input"] = "Count from 1 to 100."
	if _, err := turn(cancelRequest, true); err != nil {
		return nil, err
	}
	return first, nil
}

func nativeProbeID(object fields, key string) string {
	id, _ := object[key].(string)
	if len(id) == 0 || len(id) > 512 {
		return ""
	}
	return id
}
