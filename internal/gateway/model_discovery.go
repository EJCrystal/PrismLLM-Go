package gateway

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
)

type discoveryInput struct {
	channelRequest
	ChannelID, KeyID, EgressProxyID string
	ClearEgressProxy                bool
	EgressProxy                     fields
}

type discoveredModel struct {
	ID            string   `json:"id"`
	Name          any      `json:"name"`
	OwnedBy       any      `json:"ownedBy"`
	Authorized    bool     `json:"authorized"`
	CanonicalID   string   `json:"canonicalModelId,omitempty"`
	MappingSource string   `json:"mappingSource,omitempty"`
	Protocols     []string `json:"protocols"`
}

func modelKey(c Channel, keyID, model string) (ChannelKey, error) {
	for _, key := range c.Keys {
		if keyID != "" && key.ID != keyID {
			continue
		}
		if !key.Routable(nowMS()) {
			if keyID != "" {
				return ChannelKey{}, channelIssue{400, "channel_key_unavailable", "该密钥已停用"}
			}
			continue
		}
		if model == "" || slices.Contains(key.Models, model) {
			return key, nil
		}
		if keyID != "" {
			return ChannelKey{}, channelIssue{400, "model_not_authorized", "该密钥未授权指定模型"}
		}
	}
	if keyID != "" {
		return ChannelKey{}, channelIssue{404, "channel_key_not_found", "渠道密钥不存在"}
	}
	return ChannelKey{}, channelIssue{400, "no_available_channel_key", "缺少可用的渠道密钥"}
}

func modelBase(c Channel, p string) string {
	return strings.TrimRight(preferText(c.ProtocolBaseURLs[p], c.BaseURL), "/")
}

func preferText(values ...string) string {
	for _, value := range values {
		if value != "" {
			return value
		}
	}
	return ""
}

func modelProtocols(c Channel) []string {
	var preferred string
	for _, p := range []string{protocol.Gemini, protocol.Messages} {
		if slices.Contains(c.Protocols, p) && c.ProtocolAuthTypes[p] != "" {
			preferred = p
			break
		}
	}
	if preferred == "" {
		preferred = map[string]string{"google": protocol.Gemini, "anthropic": protocol.Messages}[c.AuthType]
	}
	for _, overrides := range []map[string]string{c.ProtocolAuthTypes, c.ProtocolBaseURLs} {
		for _, p := range c.Protocols {
			if overrides[p] != "" && preferred == "" {
				preferred = p
			}
		}
	}
	if preferred == "" && len(c.Protocols) == 1 {
		preferred = c.Protocols[0]
	}
	var order []string
	if c.ProtocolBaseURLs[preferred] != "" {
		for _, p := range c.Protocols {
			if c.ProtocolBaseURLs[p] == "" {
				order = append(order, p)
			}
		}
	}
	return distinctValues(append(append(order, preferred), c.Protocols...))
}

func (s *Server) discoverModels(w http.ResponseWriter, r *http.Request) {
	var input discoveryInput
	if r.Method == http.MethodPost {
		if !decode(w, r, &input) {
			return
		}
		input.Credential = strings.TrimSpace(input.Credential)
		if input.KeyID != "" && input.Credential != "" {
			fail(w, 400, "invalid_channel", "keyId 与 credential 不能同时提交")
			return
		}
		if input.EgressProxy != nil || input.ClearEgressProxy && input.EgressProxyID != "" {
			fail(w, 400, "invalid_channel_proxy", "出口代理设置无效")
			return
		}
	} else {
		input.ChannelID = r.PathValue("id")
		input.KeyID = r.URL.Query().Get("keyId")
	}
	ctx := r.Context()
	var saved Channel
	var key ChannelKey
	var err error
	if input.ChannelID != "" {
		saved, err = s.loadChannel(ctx, input.ChannelID)
		if channelReadError(w, err) {
			return
		}
		key, err = modelKey(saved, input.KeyID, "")
		if input.Credential == "" && channelWriteError(w, err) {
			return
		}
	}
	c := saved
	if r.Method == http.MethodPost {
		input.Name = "模型发现"
		if c.AuthType == "" {
			c.AuthType = "bearer"
		}
		if len(input.Protocols) == 0 {
			input.Protocols = nil
		}
		if len(c.Protocols) == 0 {
			c.Protocols = []string{protocol.Chat}
		}
		if channelWriteError(w, mergeChannel(&c, input.channelRequest)) {
			return
		}
	}
	candidates := modelProtocols(c)
	secret := input.Credential
	proxyID := key.EgressProxyID
	if input.ClearEgressProxy || input.EgressProxyID != "" {
		proxyID = input.EgressProxyID
	}
	if secret == "" {
		if saved.ID == "" {
			fail(w, 400, "invalid_channel", "发现上游模型需要提供凭据")
			return
		}
		// A discovery draft may change the base URL while referencing a stored key.
		// Only send it to protocol URLs that still match the saved channel.
		candidates = slices.DeleteFunc(candidates, func(p string) bool { return modelBase(c, p) != modelBase(saved, p) })
		if len(candidates) == 0 {
			fail(w, 400, "invalid_channel", "基础地址已变更，请重新输入上游凭据")
			return
		}
		secret, err = s.credential(key)
		if channelReadError(w, err) {
			return
		}
	} else {
		key.Models = nil
	}
	models, err := s.fetchModels(ctx, c, secret, proxyID, candidates, false)
	if channelWriteError(w, err) {
		return
	}
	for i, m := range models {
		mapping, _ := c.mapping(m.ID)
		models[i].Authorized = slices.Contains(key.Models, m.ID)
		models[i].CanonicalID = mapping.CanonicalModelID
		models[i].MappingSource = mapping.MappingSource
		models[i].Protocols = mapping.Protocols
	}
	writeJSON(w, 200, fields{"object": "list", "data": models})
}

func (s *Server) fetchModels(ctx context.Context, c Channel, secret, proxyID string, candidates []string, strict bool) ([]discoveredModel, error) {
	client, err := s.upstreamClient(ctx, proxyID)
	if err != nil {
		return nil, invalidProxy("无法使用指定的出口代理")
	}
	if proxyID != "" {
		defer client.CloseIdleConnections()
	}
	var last error
	for _, p := range candidates {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		models, err := s.fetchProtocolModels(ctx, client, c, p, secret, strict)
		if err != nil {
			last = err
			continue
		}
		if len(models) > 0 {
			return models, nil
		}
	}
	return []discoveredModel{}, last
}

var malformedCatalog = channelIssue{502, "upstream_models_invalid", "上游返回的模型列表格式无法识别"}

func (s *Server) fetchProtocolModels(parent context.Context, client *http.Client, c Channel, p, secret string, strict bool) ([]discoveredModel, error) {
	ctx, cancel := context.WithTimeout(parent, 15*time.Second)
	defer cancel()
	models := []discoveredModel{}
	seenIDs := map[string]bool{}
	seenTokens := map[string]bool{}
	query := url.Values{}
	if p == protocol.Gemini {
		query.Set("pageSize", "1000")
	}
	base := modelBase(c, p)
	headers := http.Header{"Accept": []string{"application/json"}}
	if _, err := s.configureUpstream(ctx, c, p, headers, nil, nil, ""); err != nil {
		return nil, err
	}
	setAuth(headers, c, p, secret)
	if strings.HasSuffix(base, "/backend-api/codex") {
		query.Set("client_version", preferText(headers.Get("Version"), "0.165.0"))
	}
	remaining := int64(2 << 20)
	for {
		req, err := http.NewRequestWithContext(ctx, "GET", base+"/models", nil)
		if err != nil {
			return nil, invalidChannel("模型地址无效")
		}
		req.URL.RawQuery = query.Encode()
		req.Header = headers.Clone()
		response, err := client.Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, channelIssue{504, "upstream_models_timeout", "拉取上游模型列表超时"}
			}
			return nil, channelIssue{502, "upstream_models_unreachable", "无法连接上游模型列表"}
		}
		raw, err := io.ReadAll(io.LimitReader(response.Body, remaining+1))
		response.Body.Close()
		if response.StatusCode/100 != 2 {
			return nil, channelIssue{502, "upstream_models_error", fmt.Sprintf("上游模型列表返回错误 %d", response.StatusCode)}
		}
		remaining -= int64(len(raw))
		if remaining < 0 {
			return nil, channelIssue{502, "upstream_models_too_large", "上游模型列表超过 2MB"}
		}
		if err != nil {
			return nil, malformedCatalog
		}
		anthropic := p == protocol.Messages || preferText(c.ProtocolAuthTypes[p], c.AuthType) == "anthropic"
		page, param, token, err := parseModelPage(raw, p, strict, anthropic)
		if err != nil {
			return nil, err
		}
		for _, m := range page {
			if !seenIDs[m.ID] {
				models = append(models, m)
				seenIDs[m.ID] = true
			}
		}
		if token == "" {
			break
		}
		if seenTokens[token] {
			return nil, malformedCatalog
		}
		seenTokens[token] = true
		query.Set(param, token)
	}
	slices.SortFunc(models, func(a, b discoveredModel) int { return strings.Compare(a.ID, b.ID) })
	return models, nil
}

func validSyncModel(id string) bool {
	return id != "" && utf8.RuneCountInString(id) <= 200 && strings.TrimSpace(id) == id && strings.IndexFunc(id, unicode.IsControl) < 0
}

func parseModelPage(raw []byte, p string, strict, anthropic bool) ([]discoveredModel, string, string, error) {
	var root any
	if json.Unmarshal(raw, &root) != nil {
		return nil, "", "", malformedCatalog
	}
	obj, _ := root.(fields)
	items, _ := root.([]any)
	if items == nil {
		items, _ = obj["data"].([]any)
	}
	gemini := p == protocol.Gemini || items == nil
	if items == nil {
		items, _ = obj["models"].([]any)
	}
	if items == nil {
		nested, _ := obj["data"].(fields)
		items, _ = nested["models"].([]any)
	}
	if items == nil {
		return nil, "", "", malformedCatalog
	}
	var models []discoveredModel
	for _, v := range items {
		id, _ := v.(string)
		item, _ := v.(fields)
		if item["visibility"] == "hide" {
			continue
		}
		if item != nil {
			for _, key := range []string{"slug", "id", "name"} {
				if name, ok := item[key].(string); ok && strings.TrimSpace(name) != "" {
					id = name
					break
				}
			}
		}
		if gemini {
			id = strings.TrimPrefix(id, "models/")
		}
		if strict && !validSyncModel(id) {
			return nil, "", "", malformedCatalog
		}
		if strings.TrimSpace(id) == "" {
			continue
		}
		name := item["display_name"]
		if name == nil {
			name = item["displayName"]
		}
		models = append(models, discoveredModel{ID: id, Name: name, OwnedBy: item["owned_by"]})
	}
	if gemini && obj["nextPageToken"] != nil {
		token, ok := obj["nextPageToken"].(string)
		if strict && !ok {
			return nil, "", "", malformedCatalog
		}
		if strings.TrimSpace(token) != "" {
			return models, "pageToken", token, nil
		}
	}
	if strict && p != protocol.Gemini {
		if flag, exists := obj["has_more"]; exists {
			more, ok := flag.(bool)
			if !ok {
				return nil, "", "", malformedCatalog
			}
			if more {
				id, _ := obj["last_id"].(string)
				if !anthropic || !validSyncModel(id) {
					return nil, "", "", malformedCatalog
				}
				return models, "after_id", id, nil
			}
		}
	}
	return models, "", "", nil
}
