package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
)

type modelTarget struct {
	channel      Channel
	key          ChannelKey
	model, proto string
}

func targetProtocols(c Channel, m ChannelModel) []string {
	if m.Protocols == nil {
		return c.Protocols
	}
	return slices.DeleteFunc(slices.Clone(m.Protocols), func(p string) bool { return !slices.Contains(c.Protocols, p) })
}

func (s *Server) modelTargets(w http.ResponseWriter, r *http.Request) {
	channels, err := s.loadChannels(r.Context())
	if channelReadError(w, err) {
		return
	}
	out := []fields{}
	for _, c := range channels {
		for _, m := range c.ModelMappings {
			protocols := targetProtocols(c, m)
			var keys []fields
			for _, k := range c.Keys {
				if k.Routable(nowMS()) && slices.Contains(k.Models, m.UpstreamModel) {
					keys = append(keys, fields{"id": k.ID, "name": k.Name})
				}
			}
			if len(keys) > 0 && len(protocols) > 0 {
				out = append(out, fields{"channelId": c.ID, "channelName": c.Name, "channelEnabled": c.Enabled, "model": m.UpstreamModel, "protocols": protocols, "credentials": keys})
			}
		}
	}
	writeJSON(w, 200, out)
}

func (s *Server) modelTarget(ctx context.Context, channelID, keyID, model, p string) (modelTarget, error) {
	var target modelTarget
	c, err := s.loadChannel(ctx, channelID)
	if err != nil {
		return target, err
	}
	m, ok := c.mapping(model)
	if !ok {
		return target, channelIssue{400, "model_not_authorized", "当前渠道尚未授权指定模型"}
	}
	k, err := modelKey(c, keyID, model)
	if err != nil {
		return target, err
	}
	protocols := targetProtocols(c, m)
	if p == "" && len(protocols) > 0 {
		p = protocols[0]
		if m.Protocols == nil && slices.Contains(protocols, protocol.Chat) {
			p = protocol.Chat
		}
	}
	if !slices.Contains(protocols, p) {
		return target, channelIssue{400, "model_test_protocol_unsupported", "指定模型未启用该协议"}
	}
	return modelTarget{c, k, model, p}, nil
}

func (s *Server) probeProtocols(w http.ResponseWriter, r *http.Request) {
	var req struct{ Model, KeyID string }
	if !decode(w, r, &req) {
		return
	}
	c, err := s.loadChannel(r.Context(), r.PathValue("id"))
	if channelReadError(w, err) {
		return
	}
	k, err := modelKey(c, req.KeyID, "")
	if channelWriteError(w, err) {
		return
	}
	model := strings.TrimSpace(req.Model)
	if model == "" {
		secret, err := s.credential(k)
		if channelReadError(w, err) {
			return
		}
		models, err := s.fetchModels(r.Context(), c, secret, k.EgressProxyID, modelProtocols(c), false)
		if channelWriteError(w, err) {
			return
		}
		for _, item := range models {
			if slices.Contains(k.Models, item.ID) {
				model = item.ID
				break
			}
		}
		if model == "" {
			fail(w, 502, "no_upstream_models", "上游没有返回可用的已授权模型")
			return
		}
	}
	var results []fields
	for _, p := range []string{protocol.Chat, protocol.Responses, protocol.Messages, protocol.Gemini} {
		result := s.checkModel(r.Context(), modelTarget{c, k, model, p}, "ping", 1, 20*time.Second, false)
		status := result.status
		message := result.failure
		supported := status/100 == 2 || status == 400 || status == 422 || status == 429
		if status/100 == 2 {
			message = "端点可用"
		} else if supported {
			message = fmt.Sprintf("端点存在，但探测请求被拒绝（HTTP %d）", status)
		}
		results = append(results, fields{"protocol": p, "supported": supported, "statusCode": logValue(status), "message": message})
	}
	writeJSON(w, 200, fields{"model": model, "keyId": k.ID, "keyName": k.Name, "results": results})
}

func (s *Server) testModel(w http.ResponseWriter, r *http.Request) {
	var input struct{ Model, Protocol, KeyID, Prompt string }
	if !decode(w, r, &input) {
		return
	}
	if !knownProtocol(input.Protocol) {
		fail(w, 400, "invalid_model_test_protocol", "测试协议无效")
		return
	}
	target, err := s.modelTarget(r.Context(), r.PathValue("id"), input.KeyID, strings.TrimSpace(input.Model), input.Protocol)
	if channelWriteError(w, err) {
		return
	}
	prompt := strings.TrimSpace(input.Prompt)
	if prompt == "" {
		err = s.db.QueryRowContext(r.Context(), "SELECT default_prompt FROM model_test_settings WHERE id=1").Scan(&prompt)
		if channelReadError(w, err) {
			return
		}
	}
	if utf8.RuneCountInString(prompt) > 4000 {
		fail(w, 400, "invalid_model_test_prompt", "测试提示词不能超过 4000 个字符")
		return
	}
	result := s.checkModel(r.Context(), target, prompt, 128, 45*time.Second, false)
	var usage fields
	if u := result.usage; u != (protocol.Usage{}) {
		usage = fields{"inputTokens": u.Input, "outputTokens": u.Output, "cachedTokens": u.Cached, "reasoningTokens": u.Reasoning, "totalTokens": u.Total}
	}
	writeJSON(w, 200, fields{"model": target.model, "protocol": target.proto, "prompt": prompt, "keyId": target.key.ID, "keyName": target.key.Name,
		"usage": usage, "success": result.failure == "", "statusCode": logValue(result.status), "latencyMs": result.latency, "reasoningEffort": nil,
		"responseText": logValue(clipModelText(result.text, 1000)), "upstreamReportedModel": logValue(result.reported), "errorMessage": logValue(result.failure)})
}

func clipModelText(text string, limit int) string {
	text = strings.ReplaceAll(text, "\x00", "")
	if utf8.RuneCountInString(text) <= limit {
		return text
	}
	return string([]rune(text)[:limit])
}

type modelCheck struct {
	status                  int
	latency                 int64
	text, reported, failure string
	usage                   protocol.Usage
}

func checkBody(target modelTarget, prompt string, budget int) fields {
	switch target.proto {
	case protocol.Responses:
		if budget == 1 {
			return fields{"model": target.model, "input": prompt, "max_output_tokens": budget, "stream": false}
		}
		return fields{"model": target.model, "input": []fields{{"type": "message", "role": "user", "content": []fields{{"type": "input_text", "text": prompt}}}},
			"max_output_tokens": budget, "stream": true, "store": false}
	case protocol.Gemini:
		return fields{"contents": []fields{{"role": "user", "parts": []fields{{"text": prompt}}}}, "generationConfig": fields{"maxOutputTokens": budget}}
	default:
		return fields{"model": target.model, "messages": []fields{{"role": "user", "content": prompt}}, "max_tokens": budget, "stream": false}
	}
}

func copyTestSettings(dest, source fields, keys ...string) {
	for _, key := range keys {
		switch source[key].(type) {
		case float64, string, bool:
			dest[key] = source[key]
		}
	}
}

// Question and fingerprint prompts must remain independent of the configured
// conversation, external tools and system prompt. Keep only decoding settings.
func isolatedCheck(original, overridden fields, p string) fields {
	switch p {
	case protocol.Chat:
		copyTestSettings(original, overridden, "temperature", "top_p", "seed", "presence_penalty", "frequency_penalty", "reasoning_effort", "max_tokens", "max_completion_tokens")
	case protocol.Responses:
		copyTestSettings(original, overridden, "temperature", "top_p", "max_output_tokens", "prompt_cache_key")
		if v, ok := overridden["reasoning"].(fields); ok {
			dst := fields{}
			copyTestSettings(dst, v, "effort", "summary")
			original["reasoning"] = dst
		}
	case protocol.Messages:
		copyTestSettings(original, overridden, "temperature", "top_p", "top_k", "max_tokens")
		if v, ok := overridden["thinking"].(fields); ok {
			dst := fields{}
			copyTestSettings(dst, v, "type", "budget_tokens")
			original["thinking"] = dst
		}
	case protocol.Gemini:
		if v, ok := overridden["generationConfig"].(fields); ok {
			copyTestSettings(original["generationConfig"].(fields), v, "temperature", "topP", "topK", "maxOutputTokens", "seed")
		}
	}
	return original
}

func capTestTokens(body fields, p string, limit int) {
	field := "max_tokens"
	switch p {
	case protocol.Chat:
		if body["max_completion_tokens"] != nil {
			field = "max_completion_tokens"
			delete(body, "max_tokens")
		}
	case protocol.Responses:
		field = "max_output_tokens"
	case protocol.Gemini:
		config, _ := body["generationConfig"].(fields)
		if config == nil {
			config = fields{}
			body["generationConfig"] = config
		}
		body, field = config, "maxOutputTokens"
	}
	if v, ok := body[field].(float64); ok {
		limit = min(limit, max(1, int(v)))
	}
	body[field] = limit
}

func (s *Server) checkModel(parent context.Context, target modelTarget, prompt string, budget int, timeout time.Duration, isolated bool) (result modelCheck) {
	start := time.Now()
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	defer func() {
		result.latency = time.Since(start).Milliseconds()
		if ctx.Err() == context.DeadlineExceeded {
			result.failure = "测试超时"
		}
	}()
	c, k, p := target.channel, target.key, target.proto
	c.RequestPassthrough = false
	result.failure = "无法连接上游"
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
	original := checkBody(target, prompt, budget)
	data, err := json.Marshal(original)
	if err != nil {
		return
	}
	data, err = s.configureUpstream(ctx, c, p, headers, data, nil, "prismllm-test-"+newID())
	if err != nil {
		result.failure = "无法应用上游请求设置"
		return
	}
	var body fields
	if json.Unmarshal(data, &body) != nil || body == nil {
		return
	}
	if isolated {
		body = isolatedCheck(original, body, p)
	}
	capTestTokens(body, p, budget)
	data, err = json.Marshal(body)
	if err != nil {
		return
	}
	req, err := http.NewRequestWithContext(ctx, "POST", upstreamURL(c, p, target.model, false), bytes.NewReader(data))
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
	result.status = response.StatusCode
	raw, err := io.ReadAll(io.LimitReader(response.Body, 8<<20+1))
	if err != nil || len(raw) > 8<<20 {
		result.failure = "上游响应过大或读取失败"
		return
	}
	if response.StatusCode/100 != 2 {
		result.failure = fmt.Sprintf("上游返回 HTTP %d", response.StatusCode)
		var detail struct{ Error struct{ Message string } }
		if json.Unmarshal(raw, &detail) == nil && detail.Error.Message != "" {
			result.failure += " · " + clipModelText(scrubLogError(strings.ReplaceAll(detail.Error.Message, secret, "[REDACTED]")), 300)
		}
		return
	}
	result.failure = ""
	if budget == 1 {
		return
	}
	result.parse(p, target.model, raw)
	result.reported = clipModelText(result.reported, 200)
	result.text = clipModelText(result.text, 200000)
	return
}

func (result *modelCheck) parse(p, model string, raw []byte) {
	var object struct {
		Model, ModelVersion string
		Error               any
	}
	if json.Unmarshal(raw, &object) == nil {
		result.reported = preferText(object.Model, object.ModelVersion)
		translated, usage, err := protocol.Response(p, protocol.Chat, model, raw)
		result.usage = usage
		if err != nil || object.Error != nil {
			result.failure = "上游返回错误"
			return
		}
		var message struct {
			Choices []struct{ Message struct{ Content any } }
		}
		if json.Unmarshal(translated, &message) == nil && len(message.Choices) > 0 {
			switch content := message.Choices[0].Message.Content.(type) {
			case string:
				result.text = content
			case []any:
				for _, piece := range content {
					item, _ := piece.(fields)
					text, _ := item["text"].(string)
					result.text += text
				}
			}
		}
		return
	}
	var output strings.Builder
	usage, err := protocol.Stream(context.Background(), p, protocol.Chat, model, bytes.NewReader(raw), func(chunk []byte) error {
		for line := range bytes.Lines(chunk) {
			payload, ok := bytes.CutPrefix(line, []byte("data:"))
			if !ok {
				continue
			}
			var event struct {
				Model   string
				Choices []struct{ Delta struct{ Content string } }
			}
			if json.Unmarshal(payload, &event) == nil && len(event.Choices) > 0 {
				output.WriteString(event.Choices[0].Delta.Content)
				if p == protocol.Chat && event.Model != "" {
					result.reported = event.Model
				}
			}
		}
		return nil
	})
	if p == protocol.Responses {
		for line := range bytes.Lines(raw) {
			payload, ok := bytes.CutPrefix(line, []byte("data:"))
			if !ok {
				continue
			}
			var event struct{ Response struct{ Model string } }
			if json.Unmarshal(payload, &event) == nil && event.Response.Model != "" {
				result.reported = event.Response.Model
				break
			}
		}
	}
	result.text, result.usage = output.String(), usage
	if err != nil {
		result.failure = "上游流中断或返回错误"
	}
}
