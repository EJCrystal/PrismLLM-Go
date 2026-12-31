package routing

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
)

// Cooldown describes a waiting period or a probe that is currently in flight.
type Cooldown struct {
	Until   int64
	Reason  string
	Probing bool
}

func (c Cooldown) Blocked(now int64) bool { return c.Until > now || c.Probing }

func keyRef(channelID, keyID string) string { return "key:" + channelID + ":" + keyID }

func candidateID(channelID, keyID, model string) string {
	return "kc:" + channelID + ":" + keyID + ":" + model
}

func cooldownKeys(channelID, keyID, model string) [3]string {
	return [3]string{"ch:" + channelID, keyRef(channelID, keyID), candidateID(channelID, keyID, model)}
}

// EffectiveCooldown selects the longest active cooldown across all three scopes.
func EffectiveCooldown(active map[string]Cooldown, now int64, channelID, keyID, model string) (Cooldown, string) {
	var chosen Cooldown
	var scope string
	var probing bool
	for i, key := range cooldownKeys(channelID, keyID, model) {
		state := active[key]
		probing = probing || state.Probing
		if !state.Blocked(now) {
			continue
		}
		suppliesReason := state.Until == chosen.Until && chosen.Reason == "" && state.Reason != ""
		if state.Until > chosen.Until || suppliesReason {
			chosen, scope = state, [3]string{"channel", "key", "candidate"}[i]
		}
	}
	chosen.Probing = probing
	return chosen, scope
}

type cooldownState struct {
	Cooldown
	generation uint64
	failures   int
	slowTokens int
}

type cooldownRef struct {
	key        string
	generation uint64
	probing    bool
}

// CooldownPermit ties an attempt to the generation of each scope it observed.
type CooldownPermit struct {
	router *Router
	refs   [3]cooldownRef
}

// RestoreCooldowns loads waiting and probe-ready rows before serving requests.
func (rt *Router) RestoreCooldowns(ctx context.Context) error {
	rows, err := rt.db.QueryContext(ctx, "select state_key, cooldown_until, coalesce(reason,''), consecutive_failures from cooldown_state")
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var key string
		var state cooldownState
		if err := rows.Scan(&key, &state.Until, &state.Reason, &state.failures); err != nil {
			return err
		}
		rt.cooldowns[key] = state
	}
	return rows.Err()
}

func (rt *Router) Cooldowns() map[string]Cooldown {
	rt.cooldownMu.Lock()
	defer rt.cooldownMu.Unlock()
	now := time.Now().UnixMilli()
	active := make(map[string]Cooldown)
	for key, state := range rt.cooldowns {
		if state.Blocked(now) {
			active[key] = state.Cooldown
		}
	}
	return active
}

// AcquireCooldown claims at most one probe in each expired scope. As a
// fallback, an attempt may run without taking ownership of any active probes.
func (rt *Router) AcquireCooldown(c Candidate, fallback bool) *CooldownPermit {
	rt.cooldownMu.Lock()
	defer rt.cooldownMu.Unlock()
	keys := cooldownKeys(c.Channel.ID, c.Key.ID, c.Upstream)
	now := time.Now().UnixMilli()
	permit := &CooldownPermit{router: rt}
	for i, key := range keys {
		state := rt.cooldowns[key]
		if !fallback && state.Blocked(now) {
			return nil
		}
		permit.refs[i] = cooldownRef{key, state.generation, !fallback && state.Until > 0}
	}
	for _, ref := range permit.refs {
		state := rt.cooldowns[ref.key]
		state.Probing = state.Probing || ref.probing
		rt.cooldowns[ref.key] = state
	}
	return permit
}

func (p *CooldownPermit) Release() {
	rt := p.router
	rt.cooldownMu.Lock()
	defer rt.cooldownMu.Unlock()
	for _, ref := range p.refs {
		state := rt.cooldowns[ref.key]
		if ref.probing && state.Probing && state.generation == ref.generation {
			state.generation++
			state.Probing = false
			rt.cooldowns[ref.key] = state
		}
	}
}

// ClearCooldown removes a cooldown and any narrower cooldowns under its scope.
func (rt *Router) ClearCooldown(ctx context.Context, channel, key, model string) error {
	rt.cooldownMu.Lock()
	channelKey, credentialKey, candidateKey := "ch:"+channel, keyRef(channel, key), candidateID(channel, key, model)
	changes := make(map[string]cooldownWrite)
	for id, previous := range rt.cooldowns {
		matches := id == candidateKey
		if model == "" && key != "" {
			matches = id == credentialKey || strings.HasPrefix(id, candidateKey)
		} else if key == "" {
			matches = id == channelKey || strings.HasPrefix(id, credentialKey) || strings.HasPrefix(id, "kc:"+channel+":")
		}
		if !matches {
			continue
		}
		rt.resetCooldown(id, previous, true)
		if change, exists := rt.cooldownPending[id]; exists && change.state.Until == 0 {
			changes[id] = change
		}
	}
	rt.cooldownMu.Unlock()
	if len(changes) == 0 {
		return nil
	}
	return rt.clearCooldownWrites(ctx, changes)
}

func (rt *Router) resetCooldown(key string, previous cooldownState, manual bool) {
	state := cooldownState{generation: previous.generation, slowTokens: previous.slowTokens}
	hadCooldown := previous.Until > 0 || previous.failures > 0
	if hadCooldown || manual {
		state.generation++
	}
	if manual {
		state.slowTokens = 0
	}
	rt.cooldowns[key] = state
	if hadCooldown {
		at := time.Now().UnixMilli()
		rt.enqueueCooldownWrite(key, state, at)
		rt.cooldownHistory.record(cooldownChange{at: at, stateKey: key, cleared: true})
	}
}

func (rt *Router) startCooldown(key string, state cooldownState, reason string, duration int64) {
	at := time.Now().UnixMilli()
	state.failures++
	state.generation++
	state.Cooldown = Cooldown{Until: at + duration, Reason: reason}
	rt.cooldowns[key] = state
	rt.enqueueCooldownWrite(key, state, at)
	rt.cooldownHistory.record(cooldownChange{at: at, stateKey: key, reason: reason})
}

func transientCooldown(previousFailures int) int64 {
	base := int64(max(1, config.Int("COOLDOWN_TRANSIENT_BASE_MS", 30000)))
	limit := int64(max(config.Int("COOLDOWN_TRANSIENT_MAX_MS", 600000), int(base)))
	for range min(previousFailures, 20) {
		base += min(base, limit-base)
	}
	return base
}

// RecordFirstToken counts successive slow streams by credential and model.
// A cooldown triggered during this attempt survives its eventual completion.
func (p *CooldownPermit) RecordFirstToken(elapsed int64) bool {
	rt := p.router
	rt.cooldownMu.Lock()
	defer rt.cooldownMu.Unlock()
	ref := p.refs[2]
	state := rt.cooldowns[ref.key]
	if state.generation != ref.generation {
		return false
	}
	threshold := int64(max(100, min(600000, config.Int("TTFT_SLOW_THRESHOLD_MS", 10000))))
	if elapsed <= threshold {
		state.slowTokens = 0
	} else {
		state.slowTokens++
		if state.slowTokens >= max(1, min(100, config.Int("TTFT_SLOW_STREAK", 3))) {
			state.slowTokens = 0
			rt.startCooldown(ref.key, state, "ttft_slow", transientCooldown(state.failures))
			return true
		}
	}
	rt.cooldowns[ref.key] = state
	return false
}

// Finish records an upstream result while all of its observed generations remain current.
func (p *CooldownPermit) Finish(a requestlog.Attempt, retry time.Duration) string {
	rt := p.router
	rt.cooldownMu.Lock()
	defer rt.cooldownMu.Unlock()
	for _, ref := range p.refs {
		if rt.cooldowns[ref.key].generation != ref.generation {
			return ""
		}
	}
	if a.Outcome() == "EXCLUDED" {
		return ""
	}
	target, reason, transport := cooldownFailure(a)
	if a.ErrorCode != "" && target < 0 && a.Status() != http.StatusNotFound {
		return ""
	}
	for i, ref := range p.refs {
		if i == target || transport {
			continue
		}
		rt.resetCooldown(ref.key, rt.cooldowns[ref.key], false)
	}
	if target < 0 {
		return ""
	}
	ref := p.refs[target]
	state := rt.cooldowns[ref.key]
	duration := transientCooldown(state.failures)
	switch reason {
	case "auth_failure":
		duration = int64(max(1, config.Int("COOLDOWN_AUTH_FAILURE_MS", 600000)))
	case "rate_limited":
		limit := int64(max(1, config.Int("COOLDOWN_RATE_LIMIT_MAX_MS", 60000)))
		duration = int64(max(1, config.Int("COOLDOWN_RATE_LIMIT_DEFAULT_MS", 30000)))
		if retry > 0 {
			duration = max(1, retry.Milliseconds())
		}
		duration = min(duration, limit)
	}
	rt.startCooldown(ref.key, state, reason, duration)
	return reason
}

func cooldownFailure(a requestlog.Attempt) (target int, reason string, transport bool) {
	switch a.ErrorCode {
	case "upstream_unreachable", "upstream_empty_stream", "upstream_timeout", "stream_interrupted", "stream_timeout", "upstream_websocket_closed":
		return 0, "transient", true
	case "upstream_error", "responses_failed", "chat_failed":
	default:
		return -1, "", false
	}
	switch a.Status() {
	case http.StatusUnauthorized, http.StatusForbidden:
		return 1, "auth_failure", false
	case http.StatusTooManyRequests:
		return 2, "rate_limited", false
	case http.StatusOK:
		return 0, "transient", true
	case http.StatusNotFound:
		return -1, "", false
	default:
		if a.Status() >= 500 || a.Retryable {
			return 0, "transient", false
		}
		return -1, "", false
	}
}
