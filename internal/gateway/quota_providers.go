package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/extension"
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
	if strings.TrimSpace(site) == "" {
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
	var raw string
	switch value := v.(type) {
	case json.Number:
		raw = string(value)
	case string:
		raw = value
	default:
		return nil
	}
	unsigned := strings.TrimPrefix(strings.TrimPrefix(raw, "-"), "+")
	if len(raw) > 80 || !requestlog.ValidPriceNumber(unsigned) {
		return nil
	}
	digits, exponent, _ := strings.Cut(strings.ToLower(unsigned), "e")
	power, _ := strconv.Atoi(exponent)
	whole, fraction, _ := strings.Cut(digits, ".")
	scale := len(fraction) - power
	if len(strings.TrimLeft(whole+fraction, "0")) > 40 || scale < -20 || scale > 20 {
		return nil
	}
	number, _ := new(big.Rat).SetString(raw)
	return number
}

func quotaText(value string, limit int, secrets []string) string {
	for _, secret := range secrets {
		value = strings.ReplaceAll(value, secret, "[REDACTED]")
	}
	value = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return -1
		}
		return r
	}, value)
	return requestlog.Clip(value, limit)
}

// quotaObject tracks invalid values separately from absent optional fields.
type quotaObject struct {
	fields
	invalid bool
}

func quotaField[T any](object *quotaObject, name string) T {
	value, ok := object.fields[name].(T)
	if !ok && object.fields[name] != nil {
		object.invalid = true
	}
	return value
}

func (object *quotaObject) enabled(name string) *bool {
	if object.fields[name] == nil {
		return nil
	}
	value := quotaField[bool](object, name)
	return &value
}

func (object *quotaObject) number(name string) *big.Rat {
	value := quotaNumber(object.fields[name])
	if value == nil && object.fields[name] != nil {
		object.invalid = true
	}
	return value
}

func quotaDecimal(n *big.Rat, digits int) string {
	return strings.TrimRight(strings.TrimRight(n.FloatString(digits), "0"), ".")
}

// queryQuotaPlugin validates a plugin result before exposing or caching it.
// Unknown balances stay absent and a negative wallet balance is permitted.
func (s *Server) queryQuotaPlugin(ctx context.Context, p extension.Plugin, c channel.Channel, secret string) fields {
	invalid := quotaFailure("ERROR", "额度插件查询失败或返回结果无效")
	config, err := json.Marshal(c.Quota.Config)
	if err != nil {
		return invalid
	}
	req := fields{"channelId": c.ID, "baseUrl": c.BaseURL, "authType": c.AuthType, "credential": secret, "configJson": string(config)}
	var reply struct {
		Status, Unit, PlanName, Message string
		Remaining, Used, Limit          *json.Number
	}
	if err := s.quotaPlugins.Call(ctx, p, req, &reply); err != nil {
		return invalid
	}
	switch reply.Status {
	case "AVAILABLE":
		if reply.Remaining == nil {
			return invalid
		}
	case "UNLIMITED":
	case "UNSUPPORTED", "AUTHENTICATION_FAILED", "RATE_LIMITED", "ERROR":
		if reply.Remaining != nil || reply.Used != nil || reply.Limit != nil {
			return invalid
		}
	default:
		return invalid
	}
	secrets := []string{secret}
	out := fields{"status": reply.Status, "message": quotaText(reply.Message, 300, secrets),
		"unit": quotaText(reply.Unit, 40, secrets), "planName": quotaText(reply.PlanName, 120, secrets)}
	for field, value := range map[string]*json.Number{"remaining": reply.Remaining, "used": reply.Used, "limit": reply.Limit} {
		if value == nil {
			continue
		}
		number := quotaNumber(*value)
		if number == nil || field != "remaining" && number.Sign() < 0 {
			return invalid
		}
		out[field] = quotaDecimal(number, 20)
	}
	return out
}

func queryQuota(ctx context.Context, c channel.Channel, secret string) fields {
	config := quotaObject{fields: c.Quota.Config}
	_ = quotaField[string](&config, "baseUrl")
	rawProxy := quotaField[string](&config, "proxyUrl")
	invalid := quotaFailure("ERROR", "上游额度响应无效或查询超时，请检查地址及配置")
	if config.invalid {
		return invalid
	}
	base, ok := quotaEndpoint(c.BaseURL, config.fields)
	if !ok {
		return quotaFailure("ERROR", "额度查询地址必须与渠道同源，并使用 HTTPS 或本机回环地址")
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = (&net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}).DialContext
	defer transport.CloseIdleConnections()
	if rawProxy = strings.TrimSpace(rawProxy); rawProxy != "" {
		proxy, err := url.Parse(rawProxy)
		if err != nil || proxy.Scheme != "http" || proxy.Hostname() == "" || proxy.User != nil || proxy.RawQuery != "" || proxy.ForceQuery || strings.Contains(rawProxy, "#") || proxy.Path != "" && proxy.Path != "/" {
			return quotaFailure("ERROR", "额度查询代理配置无效，请使用不含账号密码的 http://主机:端口")
		}
		port, err := strconv.Atoi(quotaPort(proxy))
		if err != nil || port < 1 || port > 65535 {
			return quotaFailure("ERROR", "额度查询代理配置无效，请使用不含账号密码的 http://主机:端口")
		}
		transport.Proxy = http.ProxyURL(proxy)
	}
	client := http.Client{Transport: transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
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
	clean := func(value string, limit int) string { return quotaText(value, limit, []string{secret}) }
	if c.Quota.ProviderID == "sub2api" {
		raw, problem := get("/v1/usage", "")
		if problem != nil {
			return problem
		}
		body := quotaObject{fields: raw}
		if valid := body.enabled("isValid"); valid != nil && !*valid && !body.invalid {
			return quotaFailure("AUTHENTICATION_FAILED", "上游凭据无效或已停用")
		}
		amount := body.number("balance")
		if amount == nil && !body.invalid {
			mode := quotaField[string](&body, "mode")
			quota := quotaField[fields](&body, "quota")
			switch {
			case body.invalid:
				return invalid
			case mode == "quota_limited" || quota != nil:
				return quotaFailure("UNSUPPORTED", "上游仅返回此密钥的限额，无法确认渠道共享余额；请使用没有额度及速率限制的上游密钥")
			case quotaField[fields](&body, "subscription") != nil:
				amount = body.number("remaining")
				if amount == nil && !body.invalid {
					return quotaFailure("UNSUPPORTED", "上游没有返回订阅共享剩余额度")
				}
			case !body.invalid:
				return quotaFailure("UNSUPPORTED", "响应中没有可确认的渠道共享余额")
			}
		}
		out := fields{"status": "AVAILABLE", "unit": clean(quotaField[string](&body, "unit"), 40),
			"planName": clean(quotaField[string](&body, "planName"), 120)}
		if body.invalid || amount == nil {
			return invalid
		}
		if raw["balance"] == nil && amount.Cmp(big.NewRat(-1, 1)) == 0 {
			out["status"] = "UNLIMITED"
		} else {
			out["remaining"] = quotaDecimal(amount, 20)
		}
		return out
	}
	var remaining, used *big.Rat
	mode := quotaField[string](&config, "authMode")
	if config.invalid {
		return invalid
	}
	if config.fields["authMode"] == nil {
		mode = "token"
	}
	switch mode {
	case "system":
		id, err := strconv.ParseInt(fmt.Sprint(config.fields["userId"]), 10, 64)
		if err != nil || id <= 0 {
			return quotaFailure("ERROR", "请填写有效的 New API 用户 ID（正整数）")
		}
		raw, problem := get("/api/user/self", strconv.FormatInt(id, 10))
		if problem != nil {
			return problem
		}
		body := quotaObject{fields: raw}
		success := body.enabled("success")
		if body.invalid {
			return invalid
		}
		if success == nil || !*success {
			return quotaFailure("ERROR", "上游未返回有效账户信息，请核对系统访问令牌和用户 ID")
		}
		data := quotaObject{fields: quotaField[fields](&body, "data")}
		if data.fields == nil {
			return invalid
		}
		user := data.number("id")
		if data.invalid {
			return invalid
		}
		if user == nil || user.Cmp(big.NewRat(id, 1)) != 0 {
			return quotaFailure("AUTHENTICATION_FAILED", "系统访问令牌所属用户与配置的用户 ID 不一致")
		}
		remaining, used = data.number("quota"), data.number("used_quota")
		if data.invalid {
			return invalid
		}
	case "token":
		raw, problem := get("/api/usage/token/", "")
		if problem != nil {
			return problem
		}
		body := quotaObject{fields: raw}
		code := body.enabled("code")
		if body.invalid {
			return invalid
		}
		if code != nil && !*code {
			return quotaFailure("ERROR", "上游未能返回有效的账户额度")
		}
		success := body.enabled("success")
		if body.invalid {
			return invalid
		}
		if success != nil && !*success {
			return quotaFailure("ERROR", "上游未能返回有效的账户额度")
		}
		data := quotaObject{fields: quotaField[fields](&body, "data")}
		user := quotaObject{fields: quotaField[fields](&data, "user_quota")}
		if body.invalid || data.invalid {
			return invalid
		}
		if user.fields == nil {
			return quotaFailure("UNSUPPORTED", "此上游未通过模型令牌提供账户额度，请改用系统访问令牌 + 用户 ID 查询")
		}
		remaining, used = user.number("total_available"), user.number("total_used")
		if user.invalid {
			return invalid
		}
	default:
		return quotaFailure("ERROR", "New API 额度查询认证方式无效")
	}
	if remaining == nil {
		return invalid
	}
	raw, _ := get("/api/status", "")
	body := quotaObject{fields: raw}
	status := quotaObject{fields: quotaField[fields](&body, "data")}
	divisor := status.number("quota_per_unit")
	unit := quotaField[string](&status, "quota_display_type")
	if status.fields["quota_display_type"] == nil {
		if display := status.enabled("display_in_currency"); display != nil && *display {
			unit = "USD"
		}
	}
	var multiplier *big.Rat
	switch unit {
	case "USD":
		multiplier = big.NewRat(1, 1)
	case "CNY":
		multiplier = status.number("usd_exchange_rate")
	case "CUSTOM":
		multiplier = status.number("custom_currency_exchange_rate")
		unit = clean(quotaField[string](&status, "custom_currency_symbol"), 40)
	}
	if status.invalid {
		return invalid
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
