package redaction

import (
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

const comparisonTTL = 30 * time.Minute

type sessionKey struct {
	client, session string
	revision        int64
}

type cachedSession struct {
	expires  int64
	size     int
	tags     []string
	bindings map[string]string
}

type cachedComparison struct {
	id, logID, expires int64
	size               int
	body               fields
	hits               map[string]fields
}

// Body comparisons and individual hit snippets have independent budgets. A
// large request can still be inspected without retaining its entire context.
type comparisonStore struct {
	mu           sync.Mutex
	sessions     map[sessionKey]*cachedSession
	sessionBytes int
	bodies, hits []cachedComparison
	timer        *time.Timer
}

func (c *comparisonStore) purge(now int64) {
	for key, v := range c.sessions {
		if v.expires <= now {
			delete(c.sessions, key)
			c.sessionBytes -= v.size
		}
	}
	expired := func(item cachedComparison) bool { return item.expires <= now }
	c.bodies = slices.DeleteFunc(c.bodies, expired)
	c.hits = slices.DeleteFunc(c.hits, expired)
}

func (c *comparisonStore) startCleanup() {
	if c.timer != nil {
		return
	}
	c.timer = time.AfterFunc(time.Minute, func() {
		c.mu.Lock()
		defer c.mu.Unlock()
		c.purge(time.Now().UnixMilli())
		if len(c.sessions)+len(c.hits)+len(c.bodies) > 0 {
			c.timer.Reset(time.Minute)
		} else {
			c.timer = nil
		}
	})
}

func (c *comparisonStore) clearSessions() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sessions = nil
	c.sessionBytes = 0
}

func (c *comparisonStore) bindings(client, session string, revision int64) map[string]string {
	if client == "" || session == "" {
		return map[string]string{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	key := sessionKey{client, session, revision}
	if v := c.sessions[key]; v != nil && v.expires > time.Now().UnixMilli() {
		v.expires = time.Now().UnixMilli() + comparisonTTL.Milliseconds()
		return maps.Clone(v.bindings)
	}
	return map[string]string{}
}

func (c *comparisonStore) remember(client, session string, d *Session) {
	if session == "" || client == "" || len(session) > 4096 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().UnixMilli()
	c.purge(now)
	if c.sessions == nil {
		c.sessions = make(map[sessionKey]*cachedSession)
	}
	key := sessionKey{client, session, d.cfg.Updated}
	v := c.sessions[key]
	if v == nil {
		v = &cachedSession{bindings: map[string]string{}, size: 256 + len(client) + len(session)}
		c.sessions[key] = v
	} else {
		c.sessionBytes -= v.size
	}
	v.expires = now + comparisonTTL.Milliseconds()
	for _, hit := range d.hits {
		if hit.Action != "mask" {
			continue
		}
		tag := hit.Placeholder
		value := d.bindings[tag]
		if len(value) > 8<<20 {
			continue
		}
		if _, seen := v.bindings[tag]; seen {
			continue
		}
		v.bindings[tag] = strings.Clone(value)
		v.tags = append(v.tags, tag)
		v.size += len(value) + len(tag) + 96
		for len(v.tags) > 256 || v.size > 8<<20 && len(v.tags) > 0 {
			first := v.tags[0]
			v.tags = v.tags[1:]
			v.size -= len(v.bindings[first]) + len(first) + 96
			delete(v.bindings, first)
		}
	}
	c.sessionBytes += v.size
	for len(c.sessions) > 1024 || c.sessionBytes > 8<<20 {
		var oldest sessionKey
		for k, entry := range c.sessions {
			if c.sessions[oldest] == nil || entry.expires < c.sessions[oldest].expires {
				oldest = k
			}
		}
		c.sessionBytes -= c.sessions[oldest].size
		delete(c.sessions, oldest)
	}
	c.startCleanup()
}

func retainComparison(items []cachedComparison, item cachedComparison, limit, budget int) []cachedComparison {
	items = append(items, item)
	for i := len(items) - 1; i >= 0; i-- {
		budget -= items[i].size
		if budget < 0 || len(items)-i > limit {
			return slices.Delete(items, 0, i+1)
		}
	}
	return items
}

func (c *comparisonStore) cache(id, logID int64, d *Session) {
	expires := time.Now().UnixMilli() + comparisonTTL.Milliseconds()
	snippets := cachedComparison{id: id, expires: expires, hits: map[string]fields{}, size: 256}
	for _, hit := range d.hits {
		if hit.Action != "mask" {
			continue
		}
		tag := hit.Placeholder
		before := d.bindings[tag]
		truncated := false
		if len(before) > 512 {
			n := 0
			for i := range before {
				if n == 512 {
					before = before[:i]
					truncated = true
					break
				}
				n++
			}
		}
		snippets.hits[tag] = fields{"placeholder": tag, "kind": hit.Kind, "expiresAt": expires,
			"values": []fields{{"before": strings.Clone(before), "truncated": truncated}}}
		snippets.size += len(before)*2 + len(tag) + 512
		if len(snippets.hits) == 128 {
			break
		}
	}
	body := cachedComparison{id: id, logID: logID, expires: expires}
	size := 2*(utf8.RuneCount(d.original)+utf8.RuneCount(d.Body)) + 512
	body.size = max(size, len(d.original)+len(d.Body)+512)
	if body.size <= 2<<20 {
		body.body = fields{"before": string(d.original), "after": string(d.Body), "expiresAt": expires}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(snippets.hits) > 0 {
		c.hits = retainComparison(c.hits, snippets, 512, 8<<20)
	}
	if body.body != nil {
		c.bodies = retainComparison(c.bodies, body, 32, 32<<20)
	}
	c.startCleanup()
}

func (c *comparisonStore) lookup(id int64, byLog bool) (fields, map[string]fields) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now().UnixMilli()
	var body fields
	for _, item := range c.bodies {
		if item.expires > now && (byLog && item.logID == id || !byLog && item.id == id) {
			body = item.body
			break
		}
	}
	if !byLog {
		for _, item := range c.hits {
			if item.expires > now && item.id == id {
				return body, item.hits
			}
		}
	}
	return body, nil
}

// HasComparison reports whether the original and masked request bodies are cached.
func (s *Service) HasComparison(logID int64) bool {
	body, _ := s.comparisons.lookup(logID, true)
	return body != nil
}

func (s *Service) comparison(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id < 1 {
		httpapi.Fail(w, 400, "invalid_redaction_request_id", "脱敏请求 ID 无效")
		return
	}
	body, hits := s.comparisons.lookup(id, strings.HasPrefix(r.URL.Path, "/admin/api/request-logs/"))
	if strings.HasSuffix(r.URL.Path, "/hit-comparison") {
		tag := strings.TrimSpace(r.URL.Query().Get("placeholder"))
		if tag == "" || len(tag) > 128 {
			httpapi.Fail(w, 400, "invalid_redaction_placeholder", "占位符无效")
			return
		}
		if hits[tag] == nil {
			httpapi.Fail(w, 404, "redaction_hit_comparison_unavailable", "该命中项的脱敏前后对比已过期或不可用")
			return
		}
		httpapi.JSON(w, 200, hits[tag])
		return
	}
	if body == nil {
		httpapi.Fail(w, 404, "redaction_comparison_unavailable", "脱敏前后比对已过期或不可用")
		return
	}
	httpapi.JSON(w, 200, body)
}
