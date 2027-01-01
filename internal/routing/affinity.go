package routing

import (
	"fmt"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
)

type affinityBinding struct {
	id      string
	expires int64
	version uint64
}

// AffinityKey isolates callers and invalidates prior bindings after route edits.
func (r *Route) AffinityKey(caller, source string) string {
	if source == "" || !config.Bool("ROUTING_AFFINITY_ENABLED", true) {
		return ""
	}
	parts := []string{"cache-affinity-v1", caller, r.model, fmt.Sprint(r.effectiveRevision()), source, ""}
	return credential.Hash(strings.Join(parts, string(rune(0))))
}

// bindLocked assigns one version per change, keeping all aliases of a key together.
func (rt *Router) bindLocked(key, id string, now int64) affinityBinding {
	bound := rt.bindings[key]
	if bound.id != id || bound.expires <= now {
		limit := max(1, config.Int("ROUTING_AFFINITY_MAX_ENTRIES", 20000))
		if bound.id == "" && len(rt.bindings) >= limit {
			var oldest string
			for k, v := range rt.bindings {
				if oldest == "" || v.expires < rt.bindings[oldest].expires {
					oldest = k
				}
			}
			delete(rt.bindings, oldest)
		}
		rt.bindingVersion++
		bound.id, bound.version = id, rt.bindingVersion
	}
	bound.expires = now + int64(config.Int("ROUTING_AFFINITY_TTL_MS", 900000))
	rt.bindings[key] = bound
	return bound
}

// RecordAffinity compares the version observed during selection before changing a binding.
func (rt *Router) RecordAffinity(key string, version uint64, c Candidate, success bool) {
	if key == "" {
		return
	}
	rt.mu.Lock()
	defer rt.mu.Unlock()
	current := rt.bindings[key]
	now := time.Now().UnixMilli()
	if current.expires > now && current.version != version {
		return
	}
	if success {
		rt.bindLocked(key, c.KeyRef(), now)
	} else if current.id == c.KeyRef() {
		delete(rt.bindings, key)
	}
}
