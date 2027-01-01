package detection

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

// Target is the authorized channel, credential, model and protocol for one test.
type Target struct {
	Channel         channel.Channel
	Key             channel.Key
	Model, Protocol string
}

func targetProtocols(c channel.Channel, m channel.Model) []string {
	if m.Protocols == nil {
		return c.Protocols
	}
	return slices.DeleteFunc(slices.Clone(m.Protocols), func(p string) bool { return !slices.Contains(c.Protocols, p) })
}

func (s *Service) modelTargets(w http.ResponseWriter, r *http.Request) {
	channels, err := channel.LoadAll(r.Context(), s.db)
	if httpapi.ChannelReadError(w, err) {
		return
	}
	out := []fields{}
	for _, c := range channels {
		for _, m := range c.ModelMappings {
			protocols := targetProtocols(c, m)
			var keys []fields
			for _, k := range c.Keys {
				if k.Routable(time.Now().UnixMilli()) && slices.Contains(k.Models, m.UpstreamModel) {
					keys = append(keys, fields{"id": k.ID, "name": k.Name})
				}
			}
			if len(keys) > 0 && len(protocols) > 0 {
				out = append(out, fields{"channelId": c.ID, "channelName": c.Name, "channelEnabled": c.Enabled, "model": m.UpstreamModel, "protocols": protocols, "credentials": keys})
			}
		}
	}
	httpapi.JSON(w, 200, out)
}

func (s *Service) modelTarget(ctx context.Context, channelID, keyID, model, p string) (Target, error) {
	var target Target
	c, err := channel.Load(ctx, s.db, channelID)
	if err != nil {
		return target, err
	}
	m, ok := c.Mapping(model)
	if !ok {
		return target, channel.Issue{Status: 400, Code: "model_not_authorized", Message: "当前渠道尚未授权指定模型"}
	}
	k, err := c.ModelKey(keyID, model)
	if err != nil {
		return target, err
	}
	protocols := targetProtocols(c, m)
	if p == "" && len(protocols) > 0 {
		p = protocols[0]
		if m.Protocols == nil {
			for _, preferred := range []string{protocol.Responses, protocol.Chat, protocol.Messages} {
				if slices.Contains(protocols, preferred) {
					p = preferred
					break
				}
			}
		}
	}
	if !slices.Contains(protocols, p) {
		return target, channel.Issue{Status: 400, Code: "model_test_protocol_unsupported", Message: "指定模型未启用该协议"}
	}
	return Target{c, k, model, p}, nil
}

func (s *Service) testModel(w http.ResponseWriter, r *http.Request) {
	var input struct{ Model, Protocol, KeyID, Prompt, Transport string }
	if !httpapi.Decode(w, r, &input) {
		return
	}
	if !channel.KnownProtocol(input.Protocol) {
		httpapi.Fail(w, 400, "invalid_model_test_protocol", "测试协议无效")
		return
	}
	target, err := s.modelTarget(r.Context(), r.PathValue("id"), input.KeyID, strings.TrimSpace(input.Model), input.Protocol)
	if channel.WriteError(w, err) {
		return
	}
	transport := input.Transport
	if transport == "" {
		transport = "http"
	}
	if transport != "http" && (transport != "websocket" && transport != "websocket_session" ||
		!target.Channel.RequestPassthrough || !target.Channel.ResponsesWebSocket || target.Protocol != protocol.Responses) {
		httpapi.Fail(w, 400, "invalid_test_transport", "请先启用渠道的原生 Responses WebSocket 透传")
		return
	}
	prompt := strings.TrimSpace(input.Prompt)
	if prompt == "" {
		err = s.db.QueryRowContext(r.Context(), "SELECT default_prompt FROM model_test_settings WHERE id=1").Scan(&prompt)
		if httpapi.ChannelReadError(w, err) {
			return
		}
	}
	if utf8.RuneCountInString(prompt) > 4000 {
		httpapi.Fail(w, 400, "invalid_model_test_prompt", "测试提示词不能超过 4000 个字符")
		return
	}
	result := s.checkModel(r.Context(), Probe{Target: target, Prompt: prompt, TokenLimit: 128, Timeout: 45 * time.Second, Transport: transport})
	var usage fields
	if u := result.Usage; u != (protocol.Usage{}) {
		usage = fields{"inputTokens": u.Input, "outputTokens": u.Output, "cachedTokens": u.Cached, "reasoningTokens": u.Reasoning, "totalTokens": u.Total}
	}
	httpapi.JSON(w, 200, fields{"model": target.Model, "protocol": target.Protocol, "prompt": prompt, "keyId": target.Key.ID, "keyName": target.Key.Name,
		"usage": usage, "success": result.Failure == "", "statusCode": store.Nullable(result.Status), "latencyMs": result.Latency, "reasoningEffort": nil,
		"responseText": store.Nullable(httpapi.Clip(result.Text, 1000)), "upstreamReportedModel": store.Nullable(result.Reported), "errorMessage": store.Nullable(result.Failure)})
}
