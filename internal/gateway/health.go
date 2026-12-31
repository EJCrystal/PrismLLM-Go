package gateway

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"time"
)

type healthPolicy struct {
	slowP95, slowP50 int
}

func currentHealthPolicy() healthPolicy {
	p95 := min(600000, max(100, envInt("HEALTH_SLOW_FIRST_TOKEN_MS", 30000)))
	return healthPolicy{p95, min(p95, max(100, envInt("HEALTH_SLOW_P50_FIRST_TOKEN_MS", 10000)))}
}

// A health report needs only key availability and model grants. Keep encrypted
// credentials and unrelated quota configuration out of this polling path.
type healthChannel struct {
	id                string
	enabled, routable bool
	keys              []ChannelKey
}

func (p healthWindow) channels(ctx context.Context) ([]healthChannel, error) {
	rows, err := p.tx.QueryContext(ctx, `SELECT c.id,c.enabled,coalesce(json_agg(json_build_object(
   'id',k.id,'name',k.name,'state',k.state,'probeUntil',k.probe_until,
   'autoDisableUntil',k.auto_disable_until,'autoDisableReason',k.auto_disable_reason,
   'models',ARRAY(SELECT m.upstream_model FROM channel_key_models m WHERE m.key_id=k.id ORDER BY m.upstream_model),
   'authorized',EXISTS(SELECT 1 FROM channel_key_models m JOIN channel_models cm ON cm.channel_id=c.id AND cm.upstream_model=m.upstream_model AND cm.catalog_active WHERE m.key_id=k.id)
   ) ORDER BY k.name,k.id) FILTER(WHERE k.id IS NOT NULL),'[]')
   FROM channels c LEFT JOIN channel_keys k ON c.id=k.channel_id
   WHERE c.kind='custom' AND ($1='' OR c.id=$1) GROUP BY c.id ORDER BY c.name,c.id`, p.channel)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var channels []healthChannel
	for rows.Next() {
		var c healthChannel
		var raw []byte
		if err = rows.Scan(&c.id, &c.enabled, &raw); err != nil {
			return nil, err
		}
		var keys []struct {
			ChannelKey
			Authorized bool
		}
		if err = json.Unmarshal(raw, &keys); err != nil {
			return nil, err
		}
		for _, k := range keys {
			c.routable = c.routable || k.Authorized && k.Routable(p.to)
			c.keys = append(c.keys, k.ChannelKey)
		}
		channels = append(channels, c)
	}
	return channels, rows.Err()
}

func (policy healthPolicy) state(c healthChannel, m healthMetrics, now int64, indexing bool) (string, string) {
	switch {
	case !c.enabled:
		return "DISABLED", "渠道已停用"
	case !c.routable:
		return "NO_CREDENTIALS", "没有可用的上游凭据"
	case indexing:
		return "UNKNOWN", "历史数据补齐中"
	case m.Attempts == 0:
		return "UNKNOWN", "暂无有效样本"
	case m.LastObserved == nil || now-*m.LastObserved > healthHour:
		return "UNKNOWN", "最近一小时无有效样本"
	}
	rate := float64(m.Failures) / float64(m.Attempts)
	switch {
	case rate >= criticalRate:
		return "CRITICAL", "上游失败率达到 20%"
	case rate >= warningRate:
		return "WARNING", "上游失败率达到 5%"
	case m.FirstSamples >= healthSampleThreshold && m.P95First != nil && *m.P95First > float64(policy.slowP95):
		return "WARNING", fmt.Sprintf("P95 首 token 超过 %s 判定阈值", time.Duration(policy.slowP95)*time.Millisecond)
	case m.FirstSamples >= healthSampleThreshold && m.P50First != nil && *m.P50First > float64(policy.slowP50):
		return "WARNING", fmt.Sprintf("P50 首 token 超过 %s 提示阈值", time.Duration(policy.slowP50)*time.Millisecond)
	default:
		return "HEALTHY", "成功率正常"
	}
}

func (p healthWindow) recent(ctx context.Context, channels []healthChannel, pending map[string]int64, policy healthPolicy) (map[string]healthSnapshot, error) {
	p.from = p.to - healthHour
	metrics, err := p.groups(ctx, "channel_id")
	if err != nil {
		return nil, err
	}
	snapshots := make(map[string]healthSnapshot, len(channels))
	for _, c := range channels {
		m := metrics[c.id]
		state, reason := policy.state(c, m, p.to, pending[c.id] >= p.from)
		snapshots[c.id] = healthSnapshot{p.from, p.to, m, state, reason}
	}
	return snapshots, nil
}

func (s *Server) recentHealth(ctx context.Context) (map[string]healthSnapshot, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	now := nowMS()
	p := healthWindow{from: now - healthHour, to: now, tx: tx}
	channels, err := p.channels(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := p.pending(ctx)
	if err != nil {
		return nil, err
	}
	return p.recent(ctx, channels, pending, currentHealthPolicy())
}

func (c candidate) effectiveCooldown(active map[string]cooldown, now int64) (cooldown, string) {
	var chosen cooldown
	var scope string
	for _, item := range []struct{ key, scope string }{{"ch:" + c.channel.ID, "channel"}, {c.keyRef(), "key"}, {c.id(), "candidate"}} {
		state := active[item.key]
		if state.until > now && (state.until > chosen.until || state.until == chosen.until && chosen.reason == "" && state.reason != "") {
			chosen, scope = state, item.scope
		}
	}
	return chosen, scope
}

func (c healthChannel) availability(summary fields, active map[string]cooldown, now int64, detail bool) []fields {
	var first cooldown
	total, cooling := 0, 0
	entries := []fields{}
	for _, k := range c.keys {
		for _, model := range k.Models {
			total++
			route := candidate{channel: &Channel{ID: c.id}, key: &k, upstream: model}
			cd, scope := route.effectiveCooldown(active, now)
			if cd.until > 0 {
				cooling++
				if first.until == 0 || cd.until < first.until {
					first = cd
				}
			}
			if !detail {
				continue
			}
			state, reason := "ACTIVE", k.AutoDisableReason
			var until *int64
			var cooldownScope any
			switch {
			case !c.enabled:
				state = "CHANNEL_DISABLED"
			case !k.Routable(now):
				state = k.State
				if state == "AUTO_TEMPORARY" || state == "AUTO_PERMANENT" {
					until = k.AutoDisableUntil
				}
			case cd.until > 0:
				state, reason, until, cooldownScope = "COOLDOWN", cd.reason, &cd.until, scope
			}
			entries = append(entries, fields{"keyId": k.ID, "keyName": k.Name, "model": model, "state": state, "reason": logValue(reason), "until": until, "cooldownScope": cooldownScope})
		}
	}
	summary["cooldownUntil"], summary["cooldownReason"] = logValue(first.until), logValue(first.reason)
	summary["coolingCandidates"], summary["totalCandidates"] = cooling, total
	return entries
}

func (s *Server) channelHealth(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	window := r.URL.Query().Get("window")
	if !r.URL.Query().Has("window") {
		window = "24h"
	}
	days := map[string]int64{"24h": 1, "7d": 7, "15d": 15, "30d": 30}[window]
	if days == 0 {
		fail(w, 400, "invalid_health_window", "时间范围仅支持 24h、7d、15d、30d")
		return
	}
	ctx := r.Context()
	retention, err := s.retentionPolicy(ctx)
	if err != nil {
		dbError(w, err)
		return
	}
	cooldowns, err := s.cooldowns(ctx)
	if err != nil {
		dbError(w, err)
		return
	}
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		dbError(w, err)
		return
	}
	defer tx.Rollback()
	now := nowMS()
	p := healthWindow{now - days*dayMillis, now, r.PathValue("id"), tx}
	result, err := p.report(ctx, window, retention.Days, cooldowns)
	if channelReadError(w, err) {
		return
	}
	writeJSON(w, 200, result)
}

func (p healthWindow) report(ctx context.Context, window string, days int, active map[string]cooldown) (fields, error) {
	channels, err := p.channels(ctx)
	if err != nil {
		return nil, err
	}
	if p.channel != "" && len(channels) == 0 {
		return nil, sql.ErrNoRows
	}
	policy := currentHealthPolicy()
	pending, err := p.pending(ctx)
	if err != nil {
		return nil, err
	}
	recent, err := p.recent(ctx, channels, pending, policy)
	if err != nil {
		return nil, err
	}
	metrics, err := p.groups(ctx, "channel_id")
	if err != nil {
		return nil, err
	}
	latest, err := p.latest(ctx)
	if err != nil {
		return nil, err
	}
	requests, err := p.requests(ctx)
	if err != nil {
		return nil, err
	}
	summaries := make([]fields, 0, len(channels))
	var availability []fields
	for _, c := range channels {
		m := metrics[c.id]
		state, reason := policy.state(c, m, p.to, pending[c.id] > 0)
		attempts := latest[c.id]
		if attempts == nil {
			attempts = []json.RawMessage{}
		}
		item := fields{"channelId": c.id, "metrics": m, "requests": requests[c.id], "state": state, "reason": reason, "recent": recent[c.id], "recentAttempts": attempts}
		availability = c.availability(item, active, p.to, p.channel != "")
		summaries = append(summaries, item)
	}
	indexing := len(pending) > 0
	if p.channel != "" {
		indexing = pending[p.channel] > 0
	}
	report := fields{"window": window, "from": p.from, "to": p.to, "retentionDays": days, "indexing": indexing, "channels": summaries,
		"minimumSamples": healthSampleThreshold, "staleAfterMs": healthHour, "warningErrorRate": warningRate, "criticalErrorRate": criticalRate,
		"slowFirstTokenMs": policy.slowP95, "slowP50FirstTokenMs": policy.slowP50}
	if p.channel == "" {
		return report, nil
	}
	return p.detail(ctx, channels[0], fields{"report": report, "availability": availability})
}

func (p healthWindow) detail(ctx context.Context, c healthChannel, result fields) (fields, error) {
	width := dayMillis
	if p.to-p.from == dayMillis {
		width = healthHour
	}
	metrics, err := p.groups(ctx, fmt.Sprintf("((created_at - $1) / %d)::text", width))
	if err != nil {
		return nil, err
	}
	trend := []fields{}
	for at := p.from; at < p.to; at += width {
		trend = append(trend, fields{"from": at, "to": min(at+width, p.to), "metrics": metrics[strconv.Itoa(len(trend))]})
	}
	result["trend"] = trend
	names := make(map[string]string, len(c.keys))
	for _, key := range c.keys {
		names[key.ID] = key.Name
	}
	for group, dimension := range map[string]string{"byModel": "coalesce(upstream_model,'未知模型')", "byProtocol": "coalesce(upstream_protocol,'未知协议')", "byKey": "coalesce(channel_key_id,'未知密钥')"} {
		data, err := p.groups(ctx, dimension)
		if err != nil {
			return nil, err
		}
		ids := make([]string, 0, len(data))
		for id := range data {
			ids = append(ids, id)
		}
		slices.SortFunc(ids, func(a, b string) int {
			return cmp.Or(cmp.Compare(data[b].Attempts, data[a].Attempts), cmp.Compare(a, b))
		})
		breakdown := make([]fields, 0, len(ids))
		for _, id := range ids {
			name := id
			if group == "byKey" && names[id] != "" {
				name = names[id]
			}
			breakdown = append(breakdown, fields{"id": id, "name": name, "metrics": data[id]})
		}
		result[group] = breakdown
	}
	rows, err := p.tx.QueryContext(ctx, `SELECT json_build_object('code',code,'count',n,'lastAt',last_at) FROM (
   SELECT coalesce(error_code,'HTTP '||status_code::text,'unknown') AS code,count(*) AS n,max(created_at) AS last_at
   FROM request_attempts WHERE created_at >= $1 AND created_at < $2 AND channel_id=$3 AND outcome='FAILURE'
   GROUP BY code ORDER BY n DESC,code LIMIT 10) failures`, p.from, p.to, p.channel)
	if err != nil {
		return nil, err
	}
	result["errors"], err = readJSONRows(rows)
	return result, err
}
