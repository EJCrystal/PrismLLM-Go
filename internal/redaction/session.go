package redaction

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base32"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

type hitRecord struct {
	Kind        string   `json:"kind"`
	Placeholder string   `json:"placeholder"`
	Action      string   `json:"action"`
	Count       int      `json:"count"`
	Values      []string `json:"values,omitempty"`
}

// Session holds the masked body and the bindings used to restore one response.
type Session struct {
	Body                  []byte
	Blocked, Masked       bool
	original              []byte
	cfg                   config
	key                   []byte
	detectors             []detector
	allowed               map[string]bool
	wildcard              []*regexp.Regexp
	hits                  []*hitRecord
	byTag                 map[string]*hitRecord
	bindings              map[string]string
	restored, unrecovered map[string]bool
	stream                streamState
	preview               bool
}

// HasBindings reports whether the response can contain restorable placeholders.
func (d *Session) HasBindings() bool {
	return d != nil && len(d.bindings) > 0
}

func (s *Service) newSession(cfg config) *Session {
	d := &Session{
		cfg:         cfg,
		key:         s.masterKey,
		detectors:   cfg.detectors(),
		byTag:       map[string]*hitRecord{},
		bindings:    map[string]string{},
		restored:    map[string]bool{},
		unrecovered: map[string]bool{},
		allowed:     map[string]bool{},
		hits:        []*hitRecord{},
	}
	for _, word := range cfg.Allowlist {
		d.allowed[strings.ToLower(word)] = true
		if strings.Contains(word, "*") && utf8.RuneCountInString(strings.ReplaceAll(word, "*", "")) >= 4 {
			pattern := strings.ReplaceAll(regexp.QuoteMeta(word), `\*`, ".*")
			d.wildcard = append(d.wildcard, regexp.MustCompile("(?i)^"+pattern+"$"))
		}
	}
	return d
}

func (d *Session) tag(kind, value string) string {
	mac := hmac.New(sha256.New, d.key)
	mac.Write([]byte(kind + "\x00" + value))
	digest := base32.StdEncoding.EncodeToString(mac.Sum(nil)[:5])
	return "{{" + kind + "_" + strings.ToLower(digest) + "}}"
}

func (d *Session) action(kind string) string {
	if action := d.cfg.Actions[kind]; action != "" {
		return action
	}
	return d.cfg.Action
}

func (d *Session) record(kind, value string) string {
	action := d.action(kind)
	tag := d.tag(kind, value)
	hit := d.byTag[tag]
	if hit == nil {
		hit = &hitRecord{Kind: kind, Placeholder: tag, Action: action}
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
