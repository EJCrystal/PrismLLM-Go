package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"regexp"
	"slices"
)

type ruleCondition struct {
	ID, Action, MatchLogic, RequestAction                       string
	StatusCodes                                                 []int
	StatusCodeAtLeast, Threshold, WindowMinutes, DisableMinutes int
	BodyPatterns                                                []string
	IncludeTransportFailures                                    bool
	Streak                                                      *bool
}

func (r ruleCondition) matches(a logAttempt, body string) bool {
	if a.ErrorCode == "" {
		return false
	}
	status := a.UpstreamErrorStatusCode
	hit := status == 0 && r.IncludeTransportFailures || slices.Contains(r.StatusCodes, status) || r.StatusCodeAtLeast > 0 && status >= r.StatusCodeAtLeast
	if len(r.BodyPatterns) == 0 {
		return hit
	}
	textHit := false
	for _, pattern := range r.BodyPatterns {
		compiled, err := regexp.Compile("(?i)" + pattern)
		if err == nil && (compiled.MatchString(body) || compiled.MatchString(a.UpstreamErrorCode)) {
			textHit = true
			break
		}
	}
	if len(r.StatusCodes) == 0 && r.StatusCodeAtLeast == 0 && !r.IncludeTransportFailures {
		return textHit
	}
	if r.MatchLogic == "OR" {
		return hit || textHit
	}
	return hit && textHit
}

type keyRules struct {
	Enabled  bool
	Rules    []ruleCondition
	Revision int64
}

func (s *Server) rulesFor(ctx context.Context, ch *Channel) (keyRules, error) {
	policy, err := s.globalKeyPolicy(ctx)
	if err != nil {
		return keyRules{}, err
	}
	data, err := json.Marshal(policy)
	if err != nil {
		return keyRules{}, err
	}
	var global keyRules
	if err = json.Unmarshal(data, &global); err != nil {
		return keyRules{}, err
	}
	if len(ch.KeyDisablePolicy) == 0 {
		return global, nil
	}
	var own keyRules
	if err = json.Unmarshal(ch.KeyDisablePolicy, &own); err != nil {
		return keyRules{}, err
	}
	own.Revision = ch.KeyDisablePolicyRevision
	if own.Enabled && global.Enabled {
		own.Revision = own.Revision<<32 | global.Revision
		for _, rule := range global.Rules {
			if !slices.ContainsFunc(own.Rules, func(r ruleCondition) bool { return r.ID == rule.ID }) {
				own.Rules = append(own.Rules, rule)
			}
		}
	}
	return own, nil
}

// An expired, temporarily disabled credential admits only one probe. A manual
// edit during that request wins over the eventual probe result.
func (s *Server) leaseProbe(ctx context.Context, k *ChannelKey) (bool, error) {
	if k.State != "AUTO_TEMPORARY" {
		return true, nil
	}
	now := nowMS()
	until := now + int64(envInt("TOTAL_TIMEOUT_MS", 600000)) + 5000
	result, err := s.db.ExecContext(ctx, `update channel_keys set probe_until=$1 where id=$2 and state='AUTO_TEMPORARY' and state_version=$3 and auto_disable_until<=$4 and (probe_until is null or probe_until<=$4)`, until, k.ID, k.StateVersion, now)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if n == 1 {
		k.ProbeUntil = &until
	}
	return n == 1, err
}

type keyCounter struct {
	Times []int64 `json:"timestamps"`
}

func (s *Server) recordKeyOutcome(ctx context.Context, c candidate, a *logAttempt, body string) error {
	policy, err := s.rulesFor(ctx, c.channel)
	if err != nil {
		return err
	}
	var matched *ruleCondition
	if policy.Enabled && a.ErrorCode != "" && a.StatusCode != 499 {
		for i, r := range policy.Rules {
			if r.matches(*a, body) {
				matched = &policy.Rules[i]
				break
			}
		}
		if matched != nil {
			switch matched.RequestAction {
			case "FAILOVER":
				a.Retryable = true
			case "FAIL_FAST":
				a.Retryable = false
			}
		}
	}
	k := c.key
	if k.State != "AUTO_TEMPORARY" && (a.ErrorCode != "" && (matched == nil || matched.Action == "NONE") || !policy.Enabled) {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var state string
	err = tx.QueryRowContext(ctx, `select state from channel_keys where id=$1 and state_version=$2 and config_version=$3 and probe_until is not distinct from $4 for update`, k.ID, k.StateVersion, k.ConfigVersion, k.ProbeUntil).Scan(&state)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	scope := "global"
	if c.channel.KeyDisablePolicySet {
		scope = "channel:" + c.channel.ID
	}
	var raw []byte
	err = tx.QueryRowContext(ctx, `select rule_counters from channel_key_health where key_id=$1 and policy_revision=$2 and policy_scope=$3`, k.ID, policy.Revision, scope).Scan(&raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if len(raw) == 0 && matched == nil && state == "ACTIVE" {
		return nil
	}
	counters := map[string]keyCounter{}
	if len(raw) > 0 {
		if err = json.Unmarshal(raw, &counters); err != nil {
			return err
		}
	}
	now := nowMS()
	next := state
	reason := k.AutoDisableReason
	until := k.AutoDisableUntil
	if state == "AUTO_TEMPORARY" && a.ErrorCode == "" {
		next = "ACTIVE"
		reason = ""
		until = nil
	}
	updated := map[string]keyCounter{}
	for _, rule := range policy.Rules {
		if a.ErrorCode == "" && (rule.Streak == nil || *rule.Streak) {
			continue
		}
		cutoff := now - int64(rule.WindowMinutes)*60000
		times := slices.DeleteFunc(counters[rule.ID].Times, func(t int64) bool { return t <= cutoff })
		if matched != nil && matched.ID == rule.ID && rule.Action != "NONE" {
			times = append(times, now)
			if len(times) >= rule.Threshold {
				next = "AUTO_" + rule.Action
				reason = rule.ID
				until = nil
				if next == "AUTO_TEMPORARY" {
					expires := now + int64(rule.DisableMinutes)*60000
					until = &expires
				}
				times = times[max(0, len(times)-rule.Threshold):]
			}
		}
		if len(times) > 0 {
			updated[rule.ID] = keyCounter{times}
		}
	}
	raw, err = json.Marshal(updated)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `insert into channel_key_health(key_id,policy_revision,policy_scope,rule_counters) values($1,$2,$3,$4)
 on conflict(key_id) do update set policy_revision=excluded.policy_revision,policy_scope=excluded.policy_scope,rule_counters=excluded.rule_counters`, k.ID, policy.Revision, scope, string(raw))
	if err != nil {
		return err
	}
	if state != next || state == "AUTO_TEMPORARY" {
		_, err = tx.ExecContext(ctx, `update channel_keys set state=$2,auto_disable_reason=nullif($3,''),auto_disable_until=$4,auto_disabled_at=case when $2='ACTIVE' then null else $5 end,
   probe_until=null,state_version=state_version+1,updated_at=$5 where id=$1`, k.ID, next, reason, until, now)
		if err != nil {
			return err
		}
		if state != next {
			if err = notifyKeyChange(ctx, tx, k.ID, state, reason); err != nil {
				return err
			}
			details, _ := json.Marshal(fields{"channelId": c.channel.ID, "keyId": k.ID, "state": next, "reason": reason})
			action := "channel_key.auto_disable"
			if next == "ACTIVE" {
				action = "channel_key.auto_enable"
			}
			_, err = tx.ExecContext(ctx, `insert into admin_audit_logs(actor,action,method,path,status_code,result,request_id,created_at,details) values('system',$1,'AUTO','/channels',200,'success',$2,$3,$4)`, action, newID(), now, string(details))
			if err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}

func (s *Server) recordCooldown(ctx context.Context, c candidate, a logAttempt, retry int) error {
	if a.ErrorCode == "" {
		_, err := s.db.ExecContext(ctx, "delete from cooldown_state where state_key in ($1,$2,$3) and updated_at<=$4", c.id(), c.keyRef(), "ch:"+c.channel.ID, nowMS()-a.ElapsedMs)
		return err
	}
	if a.outcome() == "EXCLUDED" || !a.Retryable {
		return nil
	}
	var id, reason string
	var duration, capMS int
	switch a.status() {
	case 401, 403:
		id = c.keyRef()
		reason = "auth_failure"
		duration = envInt("COOLDOWN_AUTH_FAILURE_MS", 600000)
	case 429:
		id = c.id()
		reason = "rate_limited"
		duration = retry * 1000
		if duration <= 0 {
			duration = envInt("COOLDOWN_RATE_LIMIT_DEFAULT_MS", 30000)
		}
		duration = min(duration, envInt("COOLDOWN_RATE_LIMIT_MAX_MS", 60000))
	default:
		if a.status() < 500 {
			return nil
		}
		id = "ch:" + c.channel.ID
		reason = "transient"
		duration = envInt("COOLDOWN_TRANSIENT_BASE_MS", 30000)
		capMS = envInt("COOLDOWN_TRANSIENT_MAX_MS", 600000)
	}
	_, err := s.db.ExecContext(ctx, `insert into cooldown_state as cd(state_key,consecutive_failures,cooldown_until,updated_at,reason) values($1,1,$2::bigint+$3::bigint,$2,$4)
 on conflict(state_key) do update set consecutive_failures=cd.consecutive_failures+1,updated_at=$2,reason=$4,
 cooldown_until=$2::bigint+case when $5::bigint>0 then least($5::bigint,$3::bigint<<least(cd.consecutive_failures,20)) else $3::bigint end`, id, nowMS(), duration, reason, capMS)
	return err
}
