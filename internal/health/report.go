package health

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

type fields = map[string]any

type thresholds struct {
	slowP95, slowP50 int
}

func currentThresholds() thresholds {
	p95 := min(600000, max(100, config.Int("HEALTH_SLOW_FIRST_TOKEN_MS", 30000)))
	p50 := min(p95, max(100, config.Int("HEALTH_SLOW_P50_FIRST_TOKEN_MS", 10000)))
	return thresholds{slowP95: p95, slowP50: p50}
}

// A health report needs only key availability and model grants. Keep encrypted
// credentials and unrelated quota configuration out of this polling path.
type channelInfo struct {
	id                string
	enabled, routable bool
	keys              []keyStatus
}

type keyStatus struct {
	ID                string   `json:"id"`
	Name              string   `json:"name"`
	State             string   `json:"state"`
	AutoDisableUntil  *int64   `json:"autoDisableUntil"`
	AutoDisableReason string   `json:"autoDisableReason"`
	ProbeUntil        *int64   `json:"probeUntil"`
	Models            []string `json:"models"`
	Authorized        bool     `json:"authorized"`
}

func (k keyStatus) routable(now int64) bool {
	return channel.Routable(k.State, k.AutoDisableUntil, k.ProbeUntil, now)
}

func (p window) channels(ctx context.Context) ([]channelInfo, error) {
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
	var channels []channelInfo
	for rows.Next() {
		var c channelInfo
		var raw []byte
		if err = rows.Scan(&c.id, &c.enabled, &raw); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(raw, &c.keys); err != nil {
			return nil, err
		}
		c.routable = slices.ContainsFunc(c.keys, func(k keyStatus) bool {
			return k.Authorized && k.routable(p.to)
		})
		channels = append(channels, c)
	}
	return channels, rows.Err()
}

func (policy thresholds) state(c channelInfo, m Metrics, now int64, indexing bool) (string, string) {
	switch {
	case !c.enabled:
		return "DISABLED", "渠道已停用"
	case !c.routable:
		return "NO_CREDENTIALS", "没有可用的上游凭据"
	case indexing:
		return "UNKNOWN", "历史数据补齐中"
	case m.Attempts == 0:
		return "UNKNOWN", "暂无有效样本"
	case m.LastObserved == nil || now-*m.LastObserved > hourMillis:
		return "UNKNOWN", "最近一小时无有效样本"
	}
	rate := float64(m.Failures) / float64(m.Attempts)
	switch {
	case rate >= criticalRate:
		return "CRITICAL", "上游失败率达到 20%"
	case rate >= WarningRate:
		return "WARNING", "上游失败率达到 5%"
	case m.FirstSamples >= SampleThreshold && m.P95First != nil && *m.P95First > float64(policy.slowP95):
		return "WARNING", fmt.Sprintf("P95 首 token 超过 %s 判定阈值", time.Duration(policy.slowP95)*time.Millisecond)
	case m.FirstSamples >= SampleThreshold && m.P50First != nil && *m.P50First > float64(policy.slowP50):
		return "WARNING", fmt.Sprintf("P50 首 token 超过 %s 提示阈值", time.Duration(policy.slowP50)*time.Millisecond)
	default:
		return "HEALTHY", "成功率正常"
	}
}

func (p window) recent(ctx context.Context, channels []channelInfo, pending map[string]int64, policy thresholds) (map[string]Snapshot, error) {
	p.from = p.to - hourMillis
	metrics, err := p.groups(ctx, "channel_id")
	if err != nil {
		return nil, err
	}
	snapshots := make(map[string]Snapshot, len(channels))
	for _, c := range channels {
		m := metrics[c.id]
		state, reason := policy.state(c, m, p.to, pending[c.id] >= p.from)
		snapshots[c.id] = Snapshot{From: p.from, To: p.to, Metrics: m, State: state, Reason: reason}
	}
	return snapshots, nil
}

func (c channelInfo) availability(summary fields, active map[string]routing.Cooldown, now int64, detail bool) []fields {
	var first routing.Cooldown
	total, cooling := 0, 0
	entries := []fields{}
	for _, k := range c.keys {
		for _, model := range k.Models {
			total++
			cd, scope := routing.EffectiveCooldown(active, now, c.id, k.ID, model)
			if cd.Until > 0 {
				cooling++
				if first.Until == 0 || cd.Until < first.Until {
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
			case !k.routable(now):
				state = k.State
				if state == "AUTO_TEMPORARY" || state == "AUTO_PERMANENT" {
					until = k.AutoDisableUntil
				}
			case cd.Until > 0:
				state, reason, until, cooldownScope = "COOLDOWN", cd.Reason, &cd.Until, scope
			}
			entries = append(entries, fields{
				"keyId": k.ID, "keyName": k.Name, "model": model,
				"state": state, "reason": store.Nullable(reason),
				"until": until, "cooldownScope": cooldownScope,
			})
		}
	}
	summary["cooldownUntil"], summary["cooldownReason"] = store.Nullable(first.Until), store.Nullable(first.Reason)
	summary["coolingCandidates"], summary["totalCandidates"] = cooling, total
	return entries
}

func (p window) report(ctx context.Context, windowName string, retentionDays int, active map[string]routing.Cooldown) (fields, error) {
	channels, err := p.channels(ctx)
	if err != nil {
		return nil, err
	}
	if p.channel != "" && len(channels) == 0 {
		return nil, sql.ErrNoRows
	}
	policy := currentThresholds()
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
		item := fields{
			"channelId": c.id, "metrics": m, "requests": requests[c.id],
			"state": state, "reason": reason,
			"recent": recent[c.id], "recentAttempts": attempts,
		}
		availability = c.availability(item, active, p.to, p.channel != "")
		summaries = append(summaries, item)
	}
	indexing := len(pending) > 0
	if p.channel != "" {
		indexing = pending[p.channel] > 0
	}
	report := fields{
		"window": windowName, "from": p.from, "to": p.to, "retentionDays": retentionDays,
		"indexing": indexing, "channels": summaries,
		"minimumSamples": SampleThreshold, "staleAfterMs": hourMillis,
		"warningErrorRate": WarningRate, "criticalErrorRate": criticalRate,
		"slowFirstTokenMs": policy.slowP95, "slowP50FirstTokenMs": policy.slowP50,
	}
	if p.channel == "" {
		return report, nil
	}
	return p.detail(ctx, channels[0], fields{"report": report, "availability": availability})
}

func (p window) detail(ctx context.Context, c channelInfo, result fields) (fields, error) {
	width := dayMillis
	if p.to-p.from == dayMillis {
		width = hourMillis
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
	result["errors"], err = store.ReadJSONRows(rows)
	return result, err
}
