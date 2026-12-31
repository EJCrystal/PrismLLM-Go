package gateway

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

type redactionRule struct {
	Kind   string `json:"kind"`
	Prefix string `json:"prefix"`
	Regex  string `json:"regex"`
}

type redactionConfig struct {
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
	Rules      []redactionRule   `json:"rules"`
	Updated    int64             `json:"updatedAt"`
}

func defaultRedactionConfig() redactionConfig {
	return redactionConfig{Secrets: true, IgnoreCase: true, Action: "mask", Actions: map[string]string{}, Categories: map[string]bool{}, Words: []string{}, Rules: []redactionRule{}, Allowlist: []string{}}
}

var redactionKindNames = []struct{ ID, Label, Group string }{
	{"API_KEY", "API 密钥", "secret"}, {"PRIVATE_KEY", "私钥", "secret"}, {"SECRET", "令牌 / 密钥字段", "secret"}, {"PASSWORD", "密码", "secret"},
	{"EMAIL", "邮箱", "personal"}, {"PHONE", "手机号", "personal"}, {"ID_CARD", "身份证号", "personal"}, {"BANK_CARD", "银行卡号", "personal"},
	{"SSN", "美国 SSN", "personal"}, {"PASSPORT", "护照号", "personal"}, {"IBAN", "IBAN", "personal"}, {"BIRTHDAY", "生日", "personal"}, {"MAC", "MAC 地址", "personal"}, {"IP", "公网 IP", "personal"}, {"TERM", "自定义词", "custom"},
}

var redactionKindChars = regexp.MustCompile(`[^A-Z0-9_]`)

func redactionKind(raw string) string {
	k := strings.Trim(redactionKindChars.ReplaceAllString(strings.ToUpper(raw), "_"), "_")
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

func (c *redactionConfig) normalize() error {
	var err error
	if c.Words, err = normalizeWords(c.Words, 2, c.IgnoreCase); err != nil {
		return err
	}
	if c.Allowlist, err = normalizeWords(c.Allowlist, 1, true); err != nil {
		return err
	}
	rules := []redactionRule{}
	for _, r := range c.Rules {
		r.Prefix = strings.TrimSpace(r.Prefix)
		r.Regex = strings.TrimSpace(r.Regex)
		r.Kind = redactionKind(r.Kind)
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
		actions[redactionKind(k)] = v
	}
	c.Actions = actions
	if c.Categories == nil {
		c.Categories = map[string]bool{}
	}
	return nil
}

func (s *Server) loadRedaction(ctx context.Context) (redactionConfig, error) {
	cfg := defaultRedactionConfig()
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

func (s *Server) registerRedaction(m *http.ServeMux) {
	m.HandleFunc("GET /admin/api/redaction/settings", s.redactionSettings)
	m.HandleFunc("PUT /admin/api/redaction/settings", s.redactionSettings)
	m.HandleFunc("POST /admin/api/redaction/preview", s.previewRedaction)
	m.HandleFunc("GET /admin/api/redaction/stats", s.redactionStats)
	m.HandleFunc("GET /admin/api/redaction/requests", s.redactionRequests)
	m.HandleFunc("GET /admin/api/redaction/values", s.redactionValues)
	m.HandleFunc("GET /admin/api/request-logs/{id}/redaction-comparison", s.redactionComparison)
	m.HandleFunc("GET /admin/api/redaction/requests/{id}/comparison", s.redactionComparison)
	m.HandleFunc("GET /admin/api/redaction/requests/{id}/hit-comparison", s.redactionComparison)
}

func (s *Server) redactionSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.Method == http.MethodPut {
		cfg := defaultRedactionConfig()
		if !decode(w, r, &cfg) {
			return
		}
		if err := cfg.normalize(); err != nil {
			fail(w, 400, "invalid_redaction_settings", err.Error())
			return
		}
		cfg.Updated = 0
		raw, _ := json.Marshal(cfg)
		_, err := s.db.ExecContext(ctx, `insert into redaction_settings(id,settings,updated_at) values(1,$1,$2)
    on conflict(id) do update set settings=excluded.settings,updated_at=greatest(excluded.updated_at,redaction_settings.updated_at+1)`, string(raw), nowMS())
		if err != nil {
			dbError(w, err)
			return
		}
		s.redactions.clearSessions()
		s.audit(r, "redaction_settings.update", "", "", nil)
	}
	cfg, err := s.loadRedaction(ctx)
	if err != nil {
		dbError(w, err)
		return
	}
	retention, err := s.retentionPolicy(ctx)
	if err != nil {
		dbError(w, err)
		return
	}
	var kinds, cats []fields
	for _, k := range redactionKindNames {
		kinds = append(kinds, fields{"id": k.ID, "label": k.Label, "group": k.Group})
		if slices.Contains([]string{"SSN", "PASSPORT", "IBAN", "BIRTHDAY", "MAC", "IP"}, k.ID) {
			cats = append(cats, fields{"id": strings.ToLower(k.ID), "label": k.Label, "defaultOn": k.ID != "IP"})
		}
	}
	writeJSON(w, 200, struct {
		redactionConfig
		Kinds      []fields `json:"kinds"`
		Categories []fields `json:"categoryOptions"`
		Logging    bool     `json:"requestBodyLoggingEnabled"`
	}{cfg, kinds, cats, retention.BodyEnabled})
}

type redactionHit struct {
	Kind        string   `json:"kind"`
	Placeholder string   `json:"placeholder"`
	Action      string   `json:"action"`
	Count       int      `json:"count"`
	Values      []string `json:"values,omitempty"`
}

type redaction struct {
	Body                  []byte
	Blocked, Masked       bool
	original              []byte
	cfg                   redactionConfig
	key                   []byte
	detectors             []redactionDetector
	allowed               map[string]bool
	wildcard              []*regexp.Regexp
	hits                  []*redactionHit
	byTag                 map[string]*redactionHit
	bindings              map[string]string
	restored, unrecovered map[string]bool
	stream                redactionStream
	preview               bool
}

func (s *Server) newRedaction(cfg redactionConfig) *redaction {
	d := &redaction{cfg: cfg, key: s.masterKey, byTag: map[string]*redactionHit{}, bindings: map[string]string{}, restored: map[string]bool{}, unrecovered: map[string]bool{}, allowed: map[string]bool{}, hits: []*redactionHit{}}
	for _, word := range cfg.Allowlist {
		d.allowed[strings.ToLower(word)] = true
		if strings.Contains(word, "*") && utf8.RuneCountInString(strings.ReplaceAll(word, "*", "")) >= 4 {
			pattern := strings.ReplaceAll(regexp.QuoteMeta(word), `\*`, ".*")
			d.wildcard = append(d.wildcard, regexp.MustCompile("(?i)^"+pattern+"$"))
		}
	}
	d.detectors = cfg.detectors()
	return d
}

func (d *redaction) tag(kind, value string) string {
	mac := hmac.New(sha256.New, d.key)
	mac.Write([]byte(kind + "\x00" + value))
	digest := base32.StdEncoding.EncodeToString(mac.Sum(nil)[:5])
	return "{{" + kind + "_" + strings.ToLower(digest) + "}}"
}

func (d *redaction) action(kind string) string {
	if action := d.cfg.Actions[kind]; action != "" {
		return action
	}
	return d.cfg.Action
}

func (d *redaction) record(kind, value string) string {
	action := d.action(kind)
	tag := d.tag(kind, value)
	hit := d.byTag[tag]
	if hit == nil {
		hit = &redactionHit{Kind: kind, Placeholder: tag, Action: action}
		d.hits = append(d.hits, hit)
		d.byTag[tag] = hit
	}
	hit.Count++
	if d.preview && utf8.RuneCountInString(value) <= 256 && len(hit.Values) < 10 && !slices.Contains(hit.Values, value) {
		hit.Values = append(hit.Values, value)
	}
	if action == "warn" {
		return value
	}
	if action == "block" {
		d.Blocked = true
	}
	d.Masked = true
	d.bindings[tag] = value
	return tag
}

func (s *Server) redactRequest(ctx context.Context, body []byte, clientID, session string) (*redaction, error) {
	cfg, err := s.loadRedaction(ctx)
	if err != nil {
		return nil, err
	}
	if !cfg.Enabled {
		return &redaction{Body: body}, nil
	}
	d := s.newRedaction(cfg)
	d.Body = body
	d.bindings = s.redactions.bindings(clientID, session, cfg.Updated)
	obj, err := decodeRedactionObject(body)
	if err != nil {
		return nil, err
	}
	masked := d.walk(obj, redactionPath{}, false)
	if d.Masked {
		d.original = body
		d.Body, err = json.Marshal(masked)
		if err != nil {
			return nil, err
		}
		if !d.Blocked {
			s.redactions.remember(clientID, session, d)
		}
	}
	if d.Blocked {
		d.Body = nil
	}
	return d, nil
}

func decodeRedactionObject(data []byte) (fields, error) {
	var obj fields
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if !json.Valid(data) || dec.Decode(&obj) != nil || obj == nil {
		return nil, errors.New("expected JSON object")
	}
	return obj, nil
}

func (s *Server) previewRedaction(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Text, Mode string
		Settings   json.RawMessage
	}
	if !decode(w, r, &req) {
		return
	}
	if utf8.RuneCountInString(req.Text) > 200000 {
		fail(w, 400, "redaction_preview_too_large", "预览文本不能超过 200000 字符")
		return
	}
	cfg := defaultRedactionConfig()
	var err error
	if len(req.Settings) == 0 || string(req.Settings) == "null" {
		cfg, err = s.loadRedaction(r.Context())
		if err != nil {
			dbError(w, err)
			return
		}
	} else {
		if err = json.Unmarshal(req.Settings, &cfg); err == nil {
			err = cfg.normalize()
		}
		if err != nil {
			fail(w, 400, "invalid_redaction_settings", "脱敏设置无效")
			return
		}
	}
	d := s.newRedaction(cfg)
	d.preview = true
	var masked, restored string
	switch strings.ToLower(strings.TrimSpace(req.Mode)) {
	case "", "text":
		masked = d.maskText(req.Text, "")
		restored = d.restoreText(masked, false)
	case "json":
		obj, err := decodeRedactionObject([]byte(req.Text))
		if err != nil {
			fail(w, 400, "invalid_redaction_preview_json", "JSON 预览需要有效的 JSON 对象请求体")
			return
		}
		d.walk(obj, redactionPath{}, false)
		data, _ := json.MarshalIndent(obj, "", "  ")
		masked = string(data)
		d.walk(obj, redactionPath{}, true)
		data, _ = json.MarshalIndent(obj, "", "  ")
		restored = string(data)
	default:
		fail(w, 400, "invalid_redaction_preview_mode", "预览模式必须为 text 或 json")
		return
	}
	unknown := []string{}
	for k := range d.unrecovered {
		unknown = append(unknown, k)
	}
	writeJSON(w, 200, fields{"maskedText": masked, "restoredText": restored, "hits": d.hits, "blocked": d.Blocked, "unrecoveredPlaceholders": unknown})
}
