package redaction

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

type rule struct {
	Kind   string `json:"kind"`
	Prefix string `json:"prefix"`
	Regex  string `json:"regex"`
}

type config struct {
	Enabled    bool              `json:"enabled"`
	Secrets    bool              `json:"secretsEnabled"`
	Personal   bool              `json:"personalEnabled"`
	Categories map[string]bool   `json:"categories"`
	Action     string            `json:"action"`
	Actions    map[string]string `json:"actions"`
	Words      []string          `json:"customWords"`
	IgnoreCase bool              `json:"customWordsCaseInsensitive"`
	Whole      bool              `json:"customWordsWhole"`
	Allowlist  []string          `json:"allowlist"`
	Rules      []rule            `json:"rules"`
	Updated    int64             `json:"updatedAt"`
}

func defaultConfig() config {
	return config{
		Secrets:    true,
		IgnoreCase: true,
		Action:     "mask",
		Actions:    map[string]string{},
		Categories: map[string]bool{},
		Words:      []string{},
		Rules:      []rule{},
		Allowlist:  []string{},
	}
}

var kindNames = []struct{ ID, Label, Group string }{
	{"API_KEY", "API 密钥", "secret"}, {"PRIVATE_KEY", "私钥", "secret"}, {"SECRET", "令牌 / 密钥字段", "secret"}, {"PASSWORD", "密码", "secret"},
	{"EMAIL", "邮箱", "personal"}, {"PHONE", "手机号", "personal"}, {"ID_CARD", "身份证号", "personal"}, {"BANK_CARD", "银行卡号", "personal"},
	{"SSN", "美国 SSN", "personal"}, {"PASSPORT", "护照号", "personal"}, {"IBAN", "IBAN", "personal"}, {"BIRTHDAY", "生日", "personal"}, {"MAC", "MAC 地址", "personal"}, {"IP", "公网 IP", "personal"}, {"TERM", "自定义词", "custom"},
}

var kindChars = regexp.MustCompile(`[^A-Z0-9_]`)

func normalizeKind(raw string) string {
	k := strings.Trim(kindChars.ReplaceAllString(strings.ToUpper(raw), "_"), "_")
	if k == "" {
		return "CUSTOM"
	}
	if k[0] < 'A' {
		k = "CUSTOM_" + k
	}
	return strings.TrimRight(k[:min(len(k), 24)], "_")
}

func normalizeWords(values []string, minimum int, ignoreCase bool) ([]string, error) {
	out := []string{}
	seen := map[string]bool{}
	for _, word := range values {
		word = strings.TrimSpace(word)
		if word == "" {
			continue
		}
		key := word
		if ignoreCase {
			key = strings.ToLower(word)
		}
		if seen[key] {
			continue
		}
		if n := utf8.RuneCountInString(word); n < minimum || n > 256 || len(out) >= 200 {
			return nil, errors.New("词条长度或数量无效")
		}
		seen[key] = true
		out = append(out, word)
	}
	return out, nil
}

func (c *config) normalize() error {
	var err error
	if c.Words, err = normalizeWords(c.Words, 2, c.IgnoreCase); err != nil {
		return err
	}
	if c.Allowlist, err = normalizeWords(c.Allowlist, 1, true); err != nil {
		return err
	}
	rules := []rule{}
	for _, r := range c.Rules {
		r.Prefix = strings.TrimSpace(r.Prefix)
		r.Regex = strings.TrimSpace(r.Regex)
		r.Kind = normalizeKind(r.Kind)
		if r.Prefix == "" && r.Regex == "" || slices.Contains(rules, r) {
			continue
		}
		if len(rules) >= 32 {
			return errors.New("自定义规则最多 32 条")
		}
		if r.Prefix != "" {
			n := utf8.RuneCountInString(r.Prefix)
			if n < 3 || n > 64 || r.Regex != "" {
				return errors.New("前缀长度须为 3 至 64，且不可同时设置正则")
			}
		} else {
			if utf8.RuneCountInString(r.Regex) > 300 {
				return errors.New("正则表达式不能超过 300 字符")
			}
			re, err := regexp.Compile(r.Regex)
			if err != nil || re.MatchString("") {
				return errors.New("正则表达式无效或会匹配空字符串")
			}
		}
		rules = append(rules, r)
	}
	c.Rules = rules
	actions := map[string]string{}
	valid := []string{"mask", "warn", "block"}
	if !slices.Contains(valid, c.Action) {
		return errors.New("脱敏动作无效")
	}
	for k, v := range c.Actions {
		if !slices.Contains(valid, v) {
			return errors.New("脱敏动作无效")
		}
		actions[normalizeKind(k)] = v
	}
	c.Actions = actions
	if c.Categories == nil {
		c.Categories = map[string]bool{}
	}
	return nil
}

func (s *Service) loadConfig(ctx context.Context) (config, error) {
	cfg := defaultConfig()
	var raw string
	var updated int64
	err := s.db.QueryRowContext(ctx, "select settings,updated_at from redaction_settings where id=1").Scan(&raw, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return cfg, nil
	}
	if err == nil {
		err = json.Unmarshal([]byte(raw), &cfg)
	}
	if err == nil {
		err = cfg.normalize()
	}
	cfg.Updated = updated
	return cfg, err
}
