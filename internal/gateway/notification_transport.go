package gateway

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var specialNotificationNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"), netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.31.196.0/24"), netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"), netip.MustParsePrefix("192.175.48.0/24"), netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("2620:4f:8000::/48"), netip.MustParsePrefix("3fff::/20"),
}

func publicNotificationAddress(ip netip.Addr) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.Zone() != "" || ip.Is6() && ip.As16()[0]&0xe0 != 0x20 {
		return false
	}
	for _, p := range specialNotificationNetworks {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

var notificationHostLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var numericHostLabel = regexp.MustCompile(`^[0-9]+$`)

func notificationURL(raw string) *url.URL {
	if len(raw) > 2048 || strings.ContainsAny(raw, " #\\") {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Scheme != "https" && u.Scheme != "http" || strings.HasSuffix(u.Host, ":") {
		return nil
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil
		}
	}
	host := strings.ToLower(u.Hostname())
	if ip, err := netip.ParseAddr(host); err == nil {
		if !publicNotificationAddress(ip) || ip.Is6() && strings.Contains(host, ".") {
			return nil
		}
		return u
	}
	parts := strings.Split(host, ".")
	if len(parts) < 2 || len(host) > 253 || strings.HasSuffix(host, ".localhost") || strings.HasSuffix(host, ".local") || numericHostLabel.MatchString(parts[len(parts)-1]) {
		return nil
	}
	numeric := true
	for _, label := range parts {
		if !notificationHostLabel.MatchString(label) {
			return nil
		}
		if !numericHostLabel.MatchString(label) && !strings.HasPrefix(label, "0x") {
			numeric = false
		}
	}
	if numeric {
		return nil
	}
	return u
}

var notificationTemplateToken = regexp.MustCompile(`\{\{([^{}]*)\}\}`)
var larkSpecial = regexp.MustCompile("[\\\\*_~\x60\\[\\]<>&]")

func validNotificationTemplate(text **string, limit int, body bool) bool {
	if *text == nil {
		return true
	}
	v := **text
	if strings.TrimSpace(v) == "" {
		*text = nil
		return true
	}
	if utf8.RuneCountInString(v) > limit || strings.IndexFunc(v, func(c rune) bool { return c == 127 || c < 32 && !(body && c == '\n') }) >= 0 {
		return false
	}
	values := notificationEvent{}.templateValues()
	for _, match := range notificationTemplateToken.FindAllStringSubmatch(v, -1) {
		if _, ok := values[strings.TrimSpace(match[1])]; !ok {
			return false
		}
	}
	return true
}

var notificationLabels = map[string]string{
	"channel.unhealthy": "渠道异常", "channel.recovered": "渠道已恢复", "key.disabled": "凭据已禁用", "key.recovered": "凭据已恢复",
	"attempt.consecutive_failures": "连续请求失败", "attempt.recovered": "请求已恢复", "notification.test": "测试通知",
	"info": "提示", "warning": "警告", "critical": "严重", "healthy": "健康", "failing": "失败中", "active": "可用", "disabled": "已禁用",
	"manual_disabled": "已手动禁用", "auto_temporary": "临时自动禁用", "auto_permanent": "永久自动禁用", "manual_disable": "手动禁用",
	"manual_recovery": "手动恢复", "auto_temporary_disable": "自动临时禁用", "auto_permanent_disable": "自动永久禁用", "probe_success": "探测成功",
	"daily_request_limit": "每日请求上限已用完", "daily_token_limit": "每日 token 上限已用完", "daily_usd_limit": "每日 USD 上限已用完",
	"expired": "已过期", "failure_rate": "失败率过高", "slow_first_token": "首个响应令牌过慢", "no_credentials": "没有可用凭据", "unknown": "未知",
	"consecutive_failures": "连续失败达到阈值", "successful_attempt": "请求成功", "admin_test": "管理员发送测试",
}

func (e notificationEvent) templateValues() map[string]string {
	label := func(s string) string {
		if v := notificationLabels[strings.ToLower(s)]; v != "" {
			return v
		}
		return s
	}
	display := func(name, id string) string {
		if name == "" {
			name = id
		}
		return clipModelText(strings.Join(strings.Fields(name), " "), 240)
	}
	values := map[string]string{
		"eventType": label(e.Type), "severity": label(e.Severity), "channel": display(e.ChannelName, e.ChannelID), "credential": display(e.KeyName, e.KeyID),
		"model": display(e.Model, ""), "previousState": label(e.Previous), "state": label(e.State), "reason": label(e.Reason), "consecutiveFailures": "",
		"occurredAt": time.UnixMilli(e.Occurred).UTC().Format(time.RFC3339Nano), "eventId": e.ID, "metrics": "",
	}
	if e.Count != nil {
		values["consecutiveFailures"] = strconv.Itoa(*e.Count)
	}
	if e.Metrics != nil {
		raw, _ := json.Marshal(e.Metrics)
		values["metrics"] = clipModelText(string(raw), 500)
	}
	return values
}

func feishuPayload(t notificationTarget, e notificationEvent, stamp, secret string) []byte {
	values := e.templateValues()
	render := func(template string, markdown bool) string {
		return notificationTemplateToken.ReplaceAllStringFunc(template, func(token string) string {
			value := values[strings.TrimSpace(token[2:len(token)-2])]
			if markdown {
				return larkSpecial.ReplaceAllStringFunc(value, func(c string) string { return fmt.Sprintf("&#%d;", c[0]) })
			}
			return value
		})
	}
	color := "blue"
	switch {
	case strings.HasSuffix(e.Type, ".recovered"):
		color = "green"
	case e.Severity == "critical":
		color = "red"
	case e.Severity == "warning":
		color = "orange"
	}
	title := map[string]string{"key.disabled": "上游凭据已禁用", "key.recovered": "上游凭据已恢复", "attempt.consecutive_failures": "上游连续失败", "attempt.recovered": "连续失败已恢复", "notification.test": "PrismLLM 测试通知"}[e.Type]
	if title == "" {
		title = values["eventType"]
	}
	if t.Title != nil {
		title = clipModelText(render(*t.Title, false), 100)
	}
	plain := func(v string) fields { return fields{"tag": "plain_text", "content": v} }
	body := "**" + values["eventType"] + "** · " + values["severity"]
	if t.Body != nil {
		body = render(*t.Body, true)
	}
	divider := fields{"tag": "hr"}
	elements := []fields{{"tag": "div", "text": fields{"tag": "lark_md", "content": body}}}
	if t.Body == nil {
		entries := []fields{}
		for _, item := range [][2]string{{"渠道", "channel"}, {"凭据", "credential"}, {"上游模型", "model"}, {"先前状态", "previousState"}, {"当前状态", "state"}, {"连续失败", "consecutiveFailures"}, {"原因", "reason"}, {"指标", "metrics"}} {
			if v := values[item[1]]; v != "" {
				entries = append(entries, fields{"is_short": true, "text": plain(item[0] + "\n" + v)})
			}
		}
		if len(entries) > 0 {
			elements = append(elements, divider, fields{"tag": "div", "fields": entries})
		}
	}
	elements = append(elements, divider, fields{"tag": "note", "elements": []fields{plain("PrismLLM · " + values["occurredAt"] + " · 事件 " + e.ID)}})
	card := fields{"config": fields{"wide_screen_mode": true}, "header": fields{"template": color, "title": plain(title)}, "elements": elements}
	data := fields{"msg_type": "interactive", "card": card}
	if secret != "" {
		signer := hmac.New(sha256.New, []byte(stamp+"\n"+secret))
		data["timestamp"] = stamp
		data["sign"] = base64.StdEncoding.EncodeToString(signer.Sum(nil))
	}
	raw, _ := json.Marshal(data)
	if len(raw) > 20*1024 && (t.Title != nil || t.Body != nil) {
		t.Title = nil
		t.Body = nil
		return feishuPayload(t, e, stamp, secret)
	}
	return raw
}

func notificationRequest(ctx context.Context, t notificationTarget, e notificationEvent, credentials [3]string) (*http.Request, string) {
	address, bearer, secret := credentials[0], credentials[1], credentials[2]
	if address == "" {
		return nil, "missing_configuration"
	}
	if notificationURL(address) == nil {
		return nil, "unsafe_url"
	}
	if t.Type != "webhook" && t.Type != "feishu" {
		return nil, "unsupported_target_type"
	}
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	body, err := json.Marshal(e)
	if err != nil || e.ID == "" {
		return nil, "invalid_payload"
	}
	if t.Type == "feishu" {
		body = feishuPayload(t, e, stamp, secret)
	}
	if len(body) > 64*1024 {
		return nil, "payload_too_large"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return nil, "unsafe_url"
	}
	req.Header.Set("Content-Type", "application/json; charset=utf-8")
	req.Header.Set("X-Prism-Event-Id", e.ID)
	if t.Type == "webhook" {
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		if secret != "" {
			signer := hmac.New(sha256.New, []byte(secret))
			signer.Write([]byte(stamp + "."))
			signer.Write(body)
			req.Header.Set("X-Prism-Timestamp", stamp)
			req.Header.Set("X-Prism-Signature", "sha256="+hex.EncodeToString(signer.Sum(nil)))
		}
	}
	return req, ""
}

type notificationResult struct {
	code   string
	status int
	retry  bool
	delay  time.Duration
}

func sendNotification(req *http.Request, feishu bool) notificationResult {
	// Resolve once, check every answer and dial the validated addresses directly.
	// The URL keeps its original host for TLS verification and the Host header.
	ctx, cancel := context.WithTimeout(req.Context(), 3*time.Second)
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", req.URL.Hostname())
	cancel()
	if err != nil || len(ips) == 0 {
		return notificationResult{code: "dns_failure", retry: true}
	}
	for i, ip := range ips {
		ips[i] = ip.Unmap()
		if !publicNotificationAddress(ips[i]) {
			return notificationResult{code: "unsafe_url"}
		}
	}
	tr := &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		_, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
		defer cancel()
		var dialer net.Dialer
		for _, ip := range ips {
			var conn net.Conn
			conn, err = dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
		}
		return nil, err
	}}
	// A single RoundTrip also avoids following redirects to another destination.
	resp, err := tr.RoundTrip(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			return notificationResult{code: "timeout", retry: true}
		}
		return notificationResult{code: "network_error", retry: true}
	}
	defer resp.Body.Close()
	return notificationResponse(resp, feishu)
}

func notificationResponse(resp *http.Response, feishu bool) notificationResult {
	status := resp.StatusCode
	result := notificationResult{status: status}
	if status == 429 || status >= 500 && status < 600 {
		result.retry = true
		result.code = "upstream_unavailable"
		if status == 429 {
			result.code = "rate_limited"
		}
		value := strings.TrimSpace(resp.Header.Get("Retry-After"))
		if n, err := strconv.ParseInt(value, 10, 64); err == nil {
			result.delay = time.Duration(min(60, max(0, n))) * time.Second
		} else if when, err := http.ParseTime(value); err == nil {
			result.delay = min(time.Minute, max(0, time.Until(when)))
		}
		return result
	}
	if status < 200 || status >= 300 {
		result.code = "http_rejected"
		return result
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8193))
	if err != nil {
		return notificationResult{code: "network_error", status: status, retry: true}
	}
	if len(body) > 8192 {
		result.code = "response_too_large"
		return result
	}
	if feishu {
		var data map[string]json.RawMessage
		if !utf8.Valid(body) || json.Unmarshal(body, &data) != nil || string(data["code"]) != "0" {
			result.code = "feishu_rejected"
		}
	}
	return result
}
