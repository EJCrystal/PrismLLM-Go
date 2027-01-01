package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/detection"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

func (s *Server) probeProtocols(w http.ResponseWriter, r *http.Request) {
	var req struct{ Model, KeyID string }
	if !httpapi.Decode(w, r, &req) {
		return
	}
	c, err := channel.Load(r.Context(), s.db, r.PathValue("id"))
	if httpapi.ChannelReadError(w, err) {
		return
	}
	k, err := c.ModelKey(req.KeyID, "")
	if channel.WriteError(w, err) {
		return
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		secret, err := s.credential(k)
		if httpapi.ChannelReadError(w, err) {
			return
		}
		models, err := s.fetchModels(r.Context(), c, secret, k.EgressProxyID, modelProtocols(c), false)
		if channel.WriteError(w, err) {
			return
		}
		if len(models) == 0 {
			httpapi.Fail(w, 502, "no_upstream_models", "上游没有返回模型，无法探测协议")
			return
		}
		model = models[0].ID
	}
	var results []fields
	for _, p := range []string{protocol.Chat, protocol.Responses, protocol.Messages, protocol.Gemini} {
		result := s.checkModel(r.Context(), detection.Probe{
			Target: detection.Target{Channel: c, Key: k, Model: model, Protocol: p},
			Prompt: "ping", TokenLimit: 1, Timeout: 20 * time.Second,
		})
		status := result.Status
		message := result.Failure
		supported := status/100 == 2 || status == 400 || status == 422 || status == 429
		if status/100 == 2 {
			message = "端点可用"
		} else if supported {
			message = fmt.Sprintf("端点存在，但探测请求被拒绝（HTTP %d）", status)
		}
		results = append(results, fields{"protocol": p, "supported": supported, "statusCode": store.Nullable(status), "message": message})
	}
	httpapi.JSON(w, 200, fields{"model": model, "keyId": k.ID, "keyName": k.Name, "results": results})
}

func (s *Server) checkModel(parent context.Context, probe detection.Probe) (result detection.Result) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(parent, probe.Timeout)
	defer cancel()
	defer func() {
		result.Latency = time.Since(start).Milliseconds()
		if ctx.Err() == context.DeadlineExceeded && !(probe.Transport != "" && probe.Channel.RequestPassthrough) {
			result.Failure = "测试超时"
		}
	}()
	if probe.Transport != "" && probe.Channel.RequestPassthrough {
		return s.checkNativeModel(ctx, probe)
	}
	c, k, p := probe.Channel, probe.Key, probe.Protocol
	c.RequestPassthrough = false
	result.Failure = "无法连接上游"
	secret, err := s.credential(k)
	if err != nil {
		return
	}
	client, err := s.upstreamClient(ctx, k.EgressProxyID)
	if err != nil {
		return
	}
	if k.EgressProxyID != "" {
		defer client.CloseIdleConnections()
	}
	headers := http.Header{"Content-Type": []string{"application/json"}}
	original := probe.Body()
	data, err := json.Marshal(original)
	if err != nil {
		return
	}
	data, err = s.upstream.Configure(ctx, c, p, headers, data, nil, "prismllm-test-"+store.NewID(), false, nil)
	if err != nil {
		result.Failure = "无法应用上游请求设置"
		return
	}
	var body fields
	if json.Unmarshal(data, &body) != nil || body == nil {
		return
	}
	body = probe.ApplySettings(original, body)
	data, err = json.Marshal(body)
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, "POST", upstreamURL(c, p, probe.Model, false), bytes.NewReader(data))
	if err != nil {
		return
	}
	req.Header = headers
	setAuth(req.Header, c, p, secret)
	response, err := client.Do(req)
	if err != nil {
		return
	}
	defer response.Body.Close()
	result.Status = response.StatusCode
	raw, err := io.ReadAll(io.LimitReader(response.Body, 8<<20+1))
	if err != nil || len(raw) > 8<<20 {
		result.Failure = "上游响应过大或读取失败"
		return
	}
	if response.StatusCode/100 != 2 {
		result.Failure = fmt.Sprintf("上游返回 HTTP %d", response.StatusCode)
		var detail struct{ Error struct{ Message string } }
		if json.Unmarshal(raw, &detail) == nil && detail.Error.Message != "" {
			result.Failure += " · " + httpapi.Clip(requestlog.ScrubError(strings.ReplaceAll(detail.Error.Message, secret, "[REDACTED]")), 300)
		}
		return
	}
	result.Failure = ""
	if probe.TokenLimit == 1 {
		return
	}
	result.Parse(p, probe.Model, raw)
	result.Reported = httpapi.Clip(result.Reported, 200)
	result.Text = httpapi.Clip(result.Text, 200000)
	return
}
