package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
)

type searchPlan struct {
	searchConfig
	request []byte
	name    string
	domains []string
}

func (t *proxyTurn) planSearch(ctx context.Context, pool []candidate) error {
	eligible := func(c candidate) bool {
		return !c.channel.RequestPassthrough && slices.Contains(c.protocols, protocol.Chat)
	}
	if !slices.ContainsFunc(pool, eligible) {
		return nil
	}
	request, name, domains, err := protocol.SearchRequest(t.log.Body)
	if err != nil || request == nil {
		return err
	}
	cfg, err := t.server.webSearchConfig(ctx)
	if err != nil || !cfg.Enabled || cfg.unreadable {
		return err
	}
	t.search = &searchPlan{cfg, request, name, domains}
	for i, c := range pool {
		if eligible(c) {
			pool[i].target = protocol.Chat
		}
	}
	return nil
}

type chatCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type chatChoice struct {
	Finish  string `json:"finish_reason"`
	Message *struct {
		Content any        `json:"content"`
		Refusal string     `json:"refusal"`
		Calls   []chatCall `json:"tool_calls"`
	} `json:"message"`
}

func (choice chatChoice) text() string {
	if text, ok := choice.Message.Content.(string); ok {
		return text
	}
	parts, _ := choice.Message.Content.([]any)
	var out strings.Builder
	for _, part := range parts {
		block, _ := part.(fields)
		text, _ := block["text"].(string)
		out.WriteString(text)
	}
	return out.String()
}

// Each upstream call consumes its own daily allowance. The caller receives
// one response and one log entry with the aggregate usage of all rounds.
func (t *proxyTurn) settleSearchRound(ctx context.Context, u protocol.Usage, known bool) error {
	total := &t.log.Usage
	total.Input += u.Input
	total.Output += u.Output
	total.Total += u.Total
	total.Cached += u.Cached
	total.CacheWrite += u.CacheWrite
	total.Reasoning += u.Reasoning
	t.log.UsageKnown = t.log.UsageKnown || known
	if t.upstreamLease.KeyID == "" {
		return nil
	}
	round := requestLog{Usage: u, UsageKnown: known, StatusCode: http.StatusOK}
	if t.log.Price != nil {
		round.Cost = t.log.Price.charge(round)
	}
	event := usageEvent{ID: newID(), Log: round, Upstream: t.upstreamLease, QuotaOnly: true}
	t.upstreamLease = quotaLease{}
	if err := t.server.writeEvent(event); err != nil {
		log.Printf("search quota journal unavailable: %v", err)
	}
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_, err, _ := t.server.persistUsage(finish, event)
	return err
}

func (t *proxyTurn) callSearchModel(ctx context.Context, client *http.Client, req *http.Request, a *logAttempt) (chatChoice, *proxyFailure) {
	resp, err := client.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return chatChoice{}, t.interruption(ctx)
		}
		return chatChoice{}, &proxyFailure{status: 502, code: "upstream_unreachable", message: "无法连接上游", retry: true}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		a.UpstreamErrorStatusCode = resp.StatusCode
		return chatChoice{}, t.reportUpstream(resp.StatusCode, body, retrySeconds(resp.Header))
	}
	const limit = 16 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	var data struct {
		Choices []chatChoice
		Usage   fields
		Model   string
		Error   fields
	}
	if err != nil || len(raw) > limit || json.Unmarshal(raw, &data) != nil || len(data.Choices) == 0 || data.Choices[0].Message == nil {
		if ctx.Err() != nil {
			return chatChoice{}, t.interruption(ctx)
		}
		if data.Error != nil {
			return chatChoice{}, t.reportUpstream(502, raw, 0)
		}
		return chatChoice{}, failure(502, "web_search_failed", "搜索轮次缺少有效的上游回复")
	}
	a.UpstreamReportedModel = data.Model
	_, usage, err := protocol.Response(protocol.Chat, protocol.Chat, t.log.Alias, raw)
	if err != nil {
		return chatChoice{}, failure(502, "web_search_failed", "搜索轮次的上游响应无效")
	}
	if err = t.settleSearchRound(ctx, usage, data.Usage != nil); err != nil {
		return chatChoice{}, storageFailure(err)
	}
	return data.Choices[0], nil
}

func (t *proxyTurn) runSearch(ctx context.Context, req *http.Request, c candidate, a *logAttempt) (result *proxyFailure) {
	client, err := t.server.upstreamClient(ctx, c.key.EgressProxyID)
	if err != nil {
		return &proxyFailure{status: 502, code: "upstream_unreachable", message: "无法连接出口代理", retry: true}
	}
	if c.key.EgressProxyID != "" {
		defer client.CloseIdleConnections()
	}
	body, err := req.GetBody()
	if err != nil {
		return failure(500, "web_search_failed", "无法读取搜索请求")
	}
	var chat fields
	decoder := json.NewDecoder(body)
	decoder.UseNumber()
	err = decoder.Decode(&chat)
	body.Close()
	if err != nil {
		return failure(400, "web_search_failed", "无法解析搜索请求")
	}
	out := t.newSearchOutput()
	defer func() {
		if result != nil && t.committed {
			out.fail(result)
		}
	}()
	for round := 1; ; round++ {
		if round > 1 {
			next, f := t.nextSearchRequest(ctx, req, chat, c)
			if f != nil {
				return f
			}
			req = next
		}
		choice, f := t.callSearchModel(ctx, client, req, a)
		if f != nil {
			if round > 1 {
				f.retry = false
			}
			return f
		}
		more, f := t.search.appendChoice(ctx, chat, choice, out, round)
		if f != nil {
			return f
		}
		if !more {
			return out.complete(choice.Finish)
		}
	}
}

func (t *proxyTurn) nextSearchRequest(ctx context.Context, previous *http.Request, chat fields, c candidate) (*http.Request, *proxyFailure) {
	raw, err := json.Marshal(chat)
	if err != nil || len(raw) > bodyLimit() {
		return nil, failure(413, "request_too_large", "多轮搜索请求超过大小限制")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, previous.URL.String(), bytes.NewReader(raw))
	if err != nil {
		return nil, failure(502, "upstream_configuration_failed", "上游地址无效")
	}
	req.Header = previous.Header.Clone()
	lease, err := t.server.reserveDaily(ctx, c.key.ID, true)
	if err != nil {
		return nil, storageFailure(err)
	}
	if lease.Blocked {
		return nil, &proxyFailure{status: 429, code: "upstream_key_rate_limit_exceeded", message: "上游密钥今日额度已用尽", retryAfter: max(1, int(time.Until(lease.ResetAt).Seconds()))}
	}
	t.upstreamLease = lease
	t.server.providers.Add(1)
	return req, nil
}

func (p *searchPlan) appendChoice(ctx context.Context, chat fields, choice chatChoice, out *searchOutput, round int) (bool, *proxyFailure) {
	text := choice.text()
	if text != "" {
		if f := out.addText(text, false); f != nil {
			return false, f
		}
	}
	if refusal := choice.Message.Refusal; refusal != "" {
		if f := out.addText(refusal, true); f != nil {
			return false, f
		}
	}
	var searches, external []chatCall
	for _, call := range choice.Message.Calls {
		if call.Function.Name == p.name {
			searches = append(searches, call)
		} else {
			external = append(external, call)
		}
	}
	if len(searches) > 0 && (round <= p.MaxRounds || round == p.MaxRounds+1 && len(external) == 0) {
		if f := p.appendResults(ctx, chat, text, searches, out, round > p.MaxRounds); f != nil {
			return false, f
		}
		if len(external) == 0 {
			return true, nil
		}
	}
	for _, call := range external {
		if f := out.addCall(call.ID, call.Function.Name, call.Function.Arguments); f != nil {
			return false, f
		}
	}
	return false, nil
}

func (p *searchPlan) appendResults(ctx context.Context, chat fields, text string, calls []chatCall, out *searchOutput, final bool) *proxyFailure {
	messages, _ := chat["messages"].([]any)
	messages = append(messages, fields{"role": "assistant", "content": text, "tool_calls": calls})
	for i, call := range calls {
		summary := "search skipped: too many searches in one round"
		switch {
		case final:
			summary = "No more searches: answer with what was found."
		case i < 5:
			var args struct{ Query string }
			_ = json.Unmarshal([]byte(call.Function.Arguments), &args)
			result, urls, err := p.search(ctx, args.Query, p.domains)
			if ctx.Err() != nil {
				return out.turn.interruption(ctx)
			}
			if err != nil {
				summary = "search failed: no results available"
			} else {
				summary = result
				if f := out.addSearch(args.Query, urls); f != nil {
					return f
				}
			}
		}
		messages = append(messages, fields{"role": "tool", "tool_call_id": call.ID, "content": summary})
	}
	chat["messages"] = messages
	chat["tool_choice"] = "auto"
	if final {
		tools, _ := chat["tools"].([]any)
		tools = slices.DeleteFunc(tools, func(raw any) bool {
			tool, _ := raw.(fields)
			fn, _ := tool["function"].(fields)
			return fn["name"] == p.name
		})
		chat["tools"] = tools
		if len(tools) == 0 {
			delete(chat, "tools")
			delete(chat, "tool_choice")
			delete(chat, "parallel_tool_calls")
		}
	}
	return nil
}
