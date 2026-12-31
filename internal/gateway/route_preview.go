package gateway

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/client"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
	"github.com/EJCrystal/PrismLLM-Go/internal/usage"
)

type routePreviewResponse struct {
	Model      string   `json:"model"`
	Candidates []string `json:"candidates"`
	Reason     *string  `json:"reason"`
	Excluded   []string `json:"excluded"`
}

func (s *Server) routePreview(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set("Cache-Control", "no-store")
	caller, err := s.clients.Find(ctx, r.PathValue("id"))
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	if caller == nil {
		httpapi.Fail(w, http.StatusNotFound, "client_key_not_found", "密钥不存在")
		return
	}
	query := r.URL.Query()
	model := strings.TrimSpace(query.Get("model"))
	if model == "" || utf8.RuneCountInString(model) > 200 {
		httpapi.Fail(w, http.StatusBadRequest, "invalid_model", "请输入模型 ID")
		return
	}
	incoming := query.Get("protocol")
	switch incoming {
	case protocol.Chat, protocol.Responses, protocol.Messages, protocol.Gemini:
	default:
		httpapi.Fail(w, http.StatusBadRequest, "invalid_protocol", "请选择入站协议")
		return
	}
	transport := query.Get("transport")
	if !query.Has("transport") {
		transport = "http"
	}
	if transport != "http" && (incoming != protocol.Responses || transport != "sse" && transport != "websocket") {
		httpapi.Fail(w, http.StatusBadRequest, "invalid_transport", "该协议不支持此传输方式")
		return
	}
	out, err := s.previewSavedRoute(ctx, caller, model, incoming, transport)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, out)
}

func (s *Server) previewSavedRoute(ctx context.Context, caller *client.Key, model, incoming, transport string) (out routePreviewResponse, err error) {
	out = routePreviewResponse{Model: model, Candidates: []string{}}
	routes, err := s.routing.Catalog(ctx)
	if err != nil {
		return out, err
	}
	now := time.Now()
	at := now.UnixMilli()
	preview := routes[model].Preview(incoming, caller, at)
	out.Excluded = preview.Excluded
	reason := preview.Reason
	if !caller.Enabled || caller.RevokedAt != nil || caller.ExpiresAt != nil && *caller.ExpiresAt <= at {
		reason = "密钥已停用、撤销或过期"
	}
	if reason != "" {
		out.Reason = &reason
		return out, nil
	}

	targets := []usage.QuotaTarget{{ID: caller.ID, Limits: caller.Limits}}
	seen := map[string]bool{}
	for _, c := range preview.Candidates {
		if !seen[c.Key.ID] {
			seen[c.Key.ID] = true
			targets = append(targets, usage.QuotaTarget{ID: c.Key.ID, Channel: true, Limits: c.Key.RateLimit})
		}
	}
	blocks, err := s.usage.Preview(ctx, targets, now)
	if err != nil {
		return out, err
	}
	reason = s.previewCallerBlock(caller, blocks[caller.ID], transport == "websocket")
	if reason != "" {
		out.Reason = &reason
		return out, nil
	}
	cooling := s.routing.Cooldowns()

	for _, c := range preview.Candidates {
		label := c.Label()
		var blocked string
		if transport == "websocket" && !(&responsesSocket{}).eligible(c) {
			blocked = "未启用原生 Responses WebSocket"
		} else {
			blocked = s.upstreamAdmissionBlock(c.Key.ID, c.Key.RateLimit, blocks[c.Key.ID], now)
		}
		if blocked != "" {
			out.Excluded = append(out.Excluded, label+" · "+blocked)
			continue
		}
		mode := "协议转换"
		if c.Channel.RequestPassthrough {
			mode = "原生透传"
		} else if slices.Contains(c.Protocols, incoming) {
			mode = "标准请求"
		}
		label += " · " + mode + " · " + strings.ToUpper(transport)
		if cd, _ := routing.EffectiveCooldown(cooling, at, c.Channel.ID, c.Key.ID, c.Upstream); cd.Blocked(at) {
			label += " · 冷却中，仅可能回退使用"
		}
		out.Candidates = append(out.Candidates, label)
	}
	if len(out.Candidates) == 0 {
		reason := "当前没有可用候选"
		out.Reason = &reason
	}
	return out, nil
}

func (s *Server) previewCallerBlock(caller *client.Key, daily string, websocket bool) string {
	var instanceFull, keyFull bool
	if websocket {
		instanceFull, keyFull = s.sockets.full(caller.ID, caller.MaxConcurrentRequests)
	}
	switch {
	case daily == "quota_pending":
		return "调用方用量待结算，额度暂未确认"
	case caller.RequestsPerMinute != nil && s.routing.MinuteRequests(caller.ID) >= *caller.RequestsPerMinute:
		return "调用方每分钟请求数已满"
	case instanceFull:
		return "实例 WebSocket 连接已满"
	case keyFull:
		return "调用方 WebSocket 连接已满"
	case daily == "daily_token_quota_exceeded":
		return "今日 token 额度已用完"
	case daily == "daily_request_quota_exceeded":
		return "今日请求数额度已用完"
	case caller.MaxConcurrentRequests != nil && s.routing.InFlight(caller.ID) >= *caller.MaxConcurrentRequests:
		return "并发请求数已达上限"
	case daily == "daily_cost_quota_exceeded":
		return "今日 USD 费用额度已用完"
	default:
		return ""
	}
}

// upstreamAdmissionBlocks uses the same read-only checks as the route preview.
func (s *Server) upstreamAdmissionBlocks(ctx context.Context, limits map[string]channel.Limits, now time.Time) (map[string]string, error) {
	targets := make([]usage.QuotaTarget, 0, len(limits))
	for id, policy := range limits {
		targets = append(targets, usage.QuotaTarget{ID: id, Channel: true, Limits: policy})
	}
	blocks, err := s.usage.Preview(ctx, targets, now)
	if err != nil {
		return nil, err
	}
	for _, target := range targets {
		if block := s.upstreamAdmissionBlock(target.ID, target.Limits, blocks[target.ID], now); block != "" {
			blocks[target.ID] = block
		}
	}
	return blocks, nil
}

func (s *Server) upstreamAdmissionBlock(id string, limits channel.Limits, daily string, now time.Time) string {
	if s.keyPolicy.Pending(id) {
		return "密钥结果待确认"
	}
	switch daily {
	case "quota_pending":
		return "渠道用量待结算，额度暂未确认"
	case "daily_request_quota_exceeded":
		return "今日请求数已满"
	case "daily_token_quota_exceeded":
		return "今日 token 已用完"
	case "daily_cost_quota_exceeded":
		return "今日 USD 已用完"
	default:
		return s.routing.UpstreamAdmissionPreview(id, limits, now)
	}
}
