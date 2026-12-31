package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
)

func quotaFailure(status, message string) fields { return fields{"status": status, "message": message} }

func quotaPort(u *url.URL) string {
	if u.Port() != "" {
		return u.Port()
	}
	if u.Scheme == "https" {
		return "443"
	}
	return "80"
}

func quotaEndpoint(base string, config fields) (string, bool) {
	origin, err := url.Parse(base)
	if err != nil {
		return "", false
	}
	site, _ := config["baseUrl"].(string)
	if site == "" {
		site = strings.TrimSuffix(strings.TrimSuffix(strings.TrimRight(base, "/"), "/v1"), "/v1beta")
	}
	dest, err := url.Parse(site)
	if err != nil || !channel.ValidBaseURL(site) || dest.Scheme != "https" && dest.Hostname() != "127.0.0.1" ||
		dest.Scheme != origin.Scheme || !strings.EqualFold(dest.Hostname(), origin.Hostname()) || quotaPort(origin) != quotaPort(dest) {
		return "", false
	}
	return strings.TrimRight(site, "/"), true
}

func quotaNumber(v any) *big.Rat {
	raw := fmt.Sprint(v)
	if len(raw) > 80 || !requestlog.ValidPriceNumber(strings.TrimPrefix(raw, "-")) {
		return nil
	}
	n, ok := new(big.Rat).SetString(raw)
	if !ok || n.Num().BitLen() > 200 || n.Denom().BitLen() > 67 {
		return nil
	}
	return n
}
func quotaDecimal(n *big.Rat, digits int) string {
	return strings.TrimRight(strings.TrimRight(n.FloatString(digits), "0"), ".")
}

func queryQuota(ctx context.Context, c channel.Channel, secret string) fields {
	config := c.Quota.Config
	base, ok := quotaEndpoint(c.BaseURL, config)
	if !ok {
		return quotaFailure("ERROR", "额度查询地址必须与渠道同源，并使用 HTTPS 或本机回环地址")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	defer transport.CloseIdleConnections()
	if raw, ok := config["proxyUrl"].(string); ok && strings.TrimSpace(raw) != "" {
		proxy, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || proxy.Scheme != "http" || proxy.Hostname() == "" || proxy.User != nil || proxy.RawQuery != "" || proxy.Fragment != "" || proxy.Path != "" && proxy.Path != "/" {
			return quotaFailure("ERROR", "额度查询代理配置无效")
		}
		transport.Proxy = http.ProxyURL(proxy)
	}
	client := http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	invalid := quotaFailure("ERROR", "上游额度响应无效或查询超时，请检查地址及配置")
	get := func(path, userID string) (fields, fields) {
		req, err := http.NewRequestWithContext(ctx, "GET", base+path, nil)
		if err != nil {
			return nil, invalid
		}
		req.Header.Set("Accept", "application/json")
		if path != "/api/status" {
			req.Header.Set("Authorization", "Bearer "+secret)
		}
		if userID != "" {
			req.Header.Set("New-Api-User", userID)
		}
		res, err := client.Do(req)
		if err != nil {
			return nil, invalid
		}
		defer res.Body.Close()
		switch res.StatusCode {
		case 401, 403:
			return nil, quotaFailure("AUTHENTICATION_FAILED", "上游凭据无效或没有查询权限")
		case 404, 405:
			return nil, quotaFailure("UNSUPPORTED", "上游不支持此额度接口")
		case 429:
			return nil, quotaFailure("RATE_LIMITED", "上游限制了额度查询频率，请稍后重试")
		}
		if res.StatusCode/100 != 2 {
			return nil, quotaFailure("ERROR", fmt.Sprintf("上游额度查询失败（HTTP %d）", res.StatusCode))
		}
		raw, err := io.ReadAll(io.LimitReader(res.Body, 1<<20+1))
		if err != nil || len(raw) > 1<<20 || !json.Valid(raw) {
			return nil, invalid
		}
		var obj fields
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.UseNumber()
		if dec.Decode(&obj) != nil || obj == nil {
			return nil, invalid
		}
		return obj, nil
	}
	clean := func(value any, limit int) string {
		str, _ := value.(string)
		str = strings.ReplaceAll(str, secret, "[REDACTED]")
		str = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}, str)
		return requestlog.Clip(str, limit)
	}
	if c.Quota.ProviderID == "sub2api" {
		body, problem := get("/v1/usage", "")
		if problem != nil {
			return problem
		}
		if body["isValid"] == false {
			return quotaFailure("AUTHENTICATION_FAILED", "上游凭据无效或已停用")
		}
		out := fields{"status": "AVAILABLE", "unit": clean(body["unit"], 40), "planName": clean(body["planName"], 120)}
		if amount := quotaNumber(body["balance"]); amount != nil {
			out["remaining"] = quotaDecimal(amount, 20)
			return out
		}
		if body["mode"] == "quota_limited" || body["quota"] != nil || body["subscription"] == nil {
			return quotaFailure("UNSUPPORTED", "响应中没有可确认的渠道共享余额")
		}
		amount := quotaNumber(body["remaining"])
		if amount == nil {
			return quotaFailure("UNSUPPORTED", "上游没有返回订阅共享剩余额度")
		}
		if amount.Cmp(big.NewRat(-1, 1)) == 0 {
			out["status"] = "UNLIMITED"
		} else {
			out["remaining"] = quotaDecimal(amount, 20)
		}
		return out
	}
	var remaining, used *big.Rat
	switch config["authMode"] {
	case "system":
		id, err := strconv.ParseInt(fmt.Sprint(config["userId"]), 10, 64)
		if err != nil || id <= 0 {
			return quotaFailure("ERROR", "请填写有效的 New API 用户 ID")
		}
		body, problem := get("/api/user/self", strconv.FormatInt(id, 10))
		if problem != nil {
			return problem
		}
		if body["success"] != true {
			return invalid
		}
		data, _ := body["data"].(fields)
		if user := quotaNumber(data["id"]); user == nil || user.Cmp(big.NewRat(id, 1)) != 0 {
			return quotaFailure("AUTHENTICATION_FAILED", "用户 ID 不一致")
		}
		remaining, used = quotaNumber(data["quota"]), quotaNumber(data["used_quota"])
	case "token", nil:
		body, problem := get("/api/usage/token/", "")
		if problem != nil {
			return problem
		}
		if body["success"] == false || body["code"] == false {
			return invalid
		}
		data, _ := body["data"].(fields)
		user, _ := data["user_quota"].(fields)
		if user == nil {
			return quotaFailure("UNSUPPORTED", "此上游未通过模型令牌提供账户额度，请改用系统访问令牌 + 用户 ID 查询")
		}
		remaining, used = quotaNumber(user["total_available"]), quotaNumber(user["total_used"])
	default:
		return quotaFailure("ERROR", "New API 额度查询认证方式无效")
	}
	if remaining == nil {
		return invalid
	}
	body, _ := get("/api/status", "")
	status, _ := body["data"].(fields)
	divisor := quotaNumber(status["quota_per_unit"])
	unit, _ := status["quota_display_type"].(string)
	if unit == "" && status["display_in_currency"] == true {
		unit = "USD"
	}
	var multiplier *big.Rat
	switch unit {
	case "USD":
		multiplier = big.NewRat(1, 1)
	case "CNY":
		multiplier = quotaNumber(status["usd_exchange_rate"])
	case "CUSTOM":
		multiplier = quotaNumber(status["custom_currency_exchange_rate"])
		unit = clean(status["custom_currency_symbol"], 40)
	}
	out := fields{"status": "AVAILABLE", "unit": unit}
	digits := 8
	if divisor == nil || divisor.Sign() <= 0 || multiplier == nil || multiplier.Sign() <= 0 || unit == "" {
		out["unit"], out["message"] = "quota", "无法确定上游币种或换算参数，按原始 quota 单位显示"
		digits = 20
	} else {
		rate := new(big.Rat).Quo(multiplier, divisor)
		remaining.Mul(remaining, rate)
		if used != nil {
			used.Mul(used, rate)
		}
	}
	out["remaining"] = quotaDecimal(remaining, digits)
	if used != nil {
		out["used"] = quotaDecimal(used, digits)
	}
	return out
}
