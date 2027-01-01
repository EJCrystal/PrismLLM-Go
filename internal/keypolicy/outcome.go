package keypolicy

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/notification"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

// LeaseProbe claims an expired temporary disable and records its new version
// on the attempt's credential snapshot.
func (s *Service) LeaseProbe(ctx context.Context, channelID string, k *channel.Key) (bool, error) {
	if s.Pending(k.ID) {
		return false, nil
	}
	now := time.Now().UnixMilli()
	lease := max(time.Minute, config.Milliseconds("FIRST_TOKEN_TIMEOUT_MS", 120000)+5*time.Second, config.Milliseconds("TOTAL_TIMEOUT_MS", 600000)+5*time.Second)
	until := now + lease.Milliseconds()
	if persistent := config.Milliseconds("PERSISTENT_TOTAL_TIMEOUT_MS", 0); persistent > 0 {
		until = max(until, now+persistent.Milliseconds()+5000)
	}
	result, err := s.db.ExecContext(ctx, `update channel_keys set probe_until=$1,state_version=state_version+1
        where id=$2 and channel_id=$3 and state='AUTO_TEMPORARY' and state_version=$4 and config_version=$5
        and auto_disable_until<=$6 and (probe_until is null or probe_until<=$6)`,
		until, k.ID, channelID, k.StateVersion, k.ConfigVersion, now)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	if n == 1 {
		k.StateVersion++
		k.ProbeUntil = &until
	}
	return n == 1, err
}

// ReleaseProbe clears the reservation only while the attempt still owns it.
func (s *Service) ReleaseProbe(ctx context.Context, channelID string, k channel.Key) error {
	if s.Pending(k.ID) {
		return nil
	}
	_, err := s.db.ExecContext(ctx, `update channel_keys set probe_until=null
        where id=$1 and channel_id=$2 and state='AUTO_TEMPORARY' and state_version=$3 and probe_until=$4`,
		k.ID, channelID, k.StateVersion, k.ProbeUntil)
	return err
}

// Available rechecks the selected snapshot under the candidate reader guard.
func (s *Service) Available(ctx context.Context, channelID string, k *channel.Key) (bool, error) {
	var available bool
	err := s.db.QueryRowContext(ctx, `select exists(
  select 1 from channel_keys k join channels c on c.id=k.channel_id
  where k.id=$1 and k.channel_id=$2 and k.state_version=$3 and k.config_version=$4 and c.enabled
  and (k.state='ACTIVE' or k.state='AUTO_TEMPORARY' and k.auto_disable_until<=$5 and (k.probe_until is null or k.probe_until<=$5)))`,
		k.ID, channelID, k.StateVersion, k.ConfigVersion, time.Now().UnixMilli()).Scan(&available)
	return available, err
}

type outcomeSignal struct {
	ErrorCode          string
	HTTPStatus         int
	Body, UpstreamCode string
}

func (signal outcomeSignal) success() bool { return signal.ErrorCode == "" }

func isTransportFailure(code string) bool {
	switch code {
	case "upstream_unreachable", "upstream_empty_stream", "upstream_timeout", "stream_interrupted", "stream_timeout":
		return true
	default:
		return false
	}
}

func signalForAttempt(a *requestlog.Attempt, body string, probing bool) (outcomeSignal, bool) {
	if a.Skipped || a.StatusCode == 499 && a.UpstreamErrorStatusCode == 0 {
		return outcomeSignal{}, false
	}
	successfulHTTP := a.StatusCode >= 200 && a.StatusCode < 300
	switch a.ErrorCode {
	case "":
		return outcomeSignal{}, true
	case "responses_cancelled", "client_cancelled", "client_disconnect":
		return outcomeSignal{}, false
	case "protocol_conversion_failed", "protocol_conversion_unsupported":
		// A 2xx received before conversion failed is sufficient to confirm a probe.
		return outcomeSignal{}, probing && successfulHTTP
	}
	if isTransportFailure(a.ErrorCode) {
		return outcomeSignal{ErrorCode: a.ErrorCode, Body: a.ErrorMessage}, true
	}
	status := a.UpstreamErrorStatusCode
	upstreamCode := a.UpstreamErrorCode
	switch a.ErrorCode {
	case "upstream_error", "chat_failed", "messages_failed", "gemini_failed":
		if a.StatusCode != 0 && (status != 0 || a.ErrorCode == "chat_failed") {
			status = a.StatusCode
		}
	case "responses_failed", "responses_incomplete":
		if a.Committed && successfulHTTP && a.Forwarding != nil && a.Forwarding.Transport == "http" {
			// The complete Responses JSON arrived successfully. Its semantic
			// result remains available in the attempt log and settlement.
			return outcomeSignal{}, true
		}
		if a.StatusCode != 0 && (status != 0 || body != "") {
			status = a.StatusCode
		}
		if upstreamCode == "" {
			upstreamCode = a.ErrorCode
		}
	}
	if status == 0 {
		return outcomeSignal{}, false
	}
	return outcomeSignal{ErrorCode: a.ErrorCode, HTTPStatus: status, Body: body, UpstreamCode: upstreamCode}, true
}

// RecordOutcome handles callers which do not already hold a candidate guard.
func (s *Service) RecordOutcome(ctx context.Context, c routing.Candidate, a *requestlog.Attempt, body string) error {
	return s.FinishOutcome(ctx, c, a, body, "", func() {})
}

// FinishOutcome enqueues a compact outcome before releasing the guard. Only
// the current request's retry decision is made on its synchronous path.
func (s *Service) FinishOutcome(ctx context.Context, c routing.Candidate, a *requestlog.Attempt, body, requestID string, release func(), requestAction ...string) error {
	k := c.Key
	signal, record := signalForAttempt(a, body, k.ProbeUntil != nil)
	if !record {
		release()
		return nil
	}
	event := outcomeEvent{
		ID: store.NewID(), ChannelID: c.Channel.ID, KeyID: k.ID, RequestID: requestID,
		ObservedAt: time.Now().UnixMilli(), StateVersion: k.StateVersion, ConfigVersion: k.ConfigVersion,
		ProbeUntil: k.ProbeUntil, Signal: signal,
	}
	diskErr := s.journal.append(event)
	release()
	var decisionErr error
	if !a.Committed && !signal.success() {
		var action string
		if len(requestAction) != 0 {
			action = requestAction[0]
		} else {
			var policy keyRules
			policy, decisionErr = rulesFor(ctx, s.db, c.Channel)
			if matched := policy.match(signal); matched != nil {
				action = matched.RequestAction
			}
		}
		switch action {
		case "FAILOVER":
			a.Retryable = true
		case "FAIL_FAST":
			a.Retryable = false
		}
	}
	err := s.replayKey(ctx, k.ID)
	s.journal.signal()
	if err == nil && !s.Pending(k.ID) {
		return decisionErr
	}
	if errors.Is(err, errWaitForReaders) {
		err = nil
	}
	if err != nil || diskErr != nil {
		if s.metrics != nil {
			s.metrics.KeyDisableFailures.Inc()
		}
	}
	return errors.Join(decisionErr, diskErr, err)
}

func databaseUnavailable(err error) bool {
	var state interface{ SQLState() string }
	var network net.Error
	return errors.Is(err, driver.ErrBadConn) || errors.Is(err, sql.ErrConnDone) || errors.As(err, &network) ||
		errors.As(err, &state) && (strings.HasPrefix(state.SQLState(), "08") || state.SQLState() == "57P01")
}

// Confirm ordinary counters without waiting on active upstream requests. If a
// threshold reached on this event changes availability, retry with a writer.
func (s *Service) confirmOutcome(ctx context.Context, event outcomeEvent) error {
	reason, err := s.applyOutcome(ctx, event, false)
	if errors.Is(err, errWaitForReaders) {
		release := s.journal.tryWriter(event.KeyID)
		if release == nil {
			return err
		}
		defer release()
		reason, err = s.applyOutcome(ctx, event, true)
	}
	if err == nil && reason != "" && s.metrics != nil {
		s.metrics.KeyDisabled(event.ChannelID, reason)
	}
	return err
}

type keyCounter struct {
	Times []int64 `json:"timestamps"`
}

func (s *Service) applyOutcome(ctx context.Context, event outcomeEvent, canDisable bool) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "set local statement_timeout='3s'"); err != nil {
		return "", err
	}
	var state, keyName string
	var disableUntil *int64
	err = tx.QueryRowContext(ctx, `select state,name,auto_disable_until from channel_keys
  where id=$1 and channel_id=$2 and state_version=$3 and ($6 or config_version=$4) and probe_until is not distinct from $5 for update`,
		event.KeyID, event.ChannelID, event.StateVersion, event.ConfigVersion, event.ProbeUntil, event.legacy).Scan(&state, &keyName, &disableUntil)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	owned := err == nil && (event.ProbeUntil == nil && state == "ACTIVE" || event.ProbeUntil != nil && state == "AUTO_TEMPORARY" && disableUntil != nil && *disableUntil <= event.ObservedAt)
	var claimed string
	err = tx.QueryRowContext(ctx, `insert into durable_key_outcome_receipts(event_id,created_at)
  values($1,$2) on conflict do nothing returning event_id`, event.ID, time.Now().UnixMilli()).Scan(&claimed)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	if !owned {
		return "", tx.Commit()
	}
	reason, err := s.updateOutcome(ctx, tx, event, state, keyName, canDisable)
	if err != nil {
		return "", err
	}
	return reason, tx.Commit()
}

func (s *Service) updateOutcome(ctx context.Context, tx *sql.Tx, event outcomeEvent, state, keyName string, canDisable bool) (string, error) {
	channelRow := channel.Channel{ID: event.ChannelID}
	var rawPolicy []byte
	if err := tx.QueryRowContext(ctx, `select name,key_disable_policy,key_disable_policy_revision from channels where id=$1`,
		event.ChannelID).Scan(&channelRow.Name, &rawPolicy, &channelRow.KeyDisablePolicyRevision); err != nil {
		return "", err
	}
	channelRow.KeyDisablePolicy = rawPolicy
	policy, err := rulesFor(ctx, tx, &channelRow)
	if err != nil {
		return "", err
	}
	matched := policy.match(event.Signal)
	if !policy.Enabled {
		if err := clearCounters(ctx, tx, event.KeyID); err != nil {
			return "", err
		}
		if event.ProbeUntil != nil {
			return "", releaseOwnedProbe(ctx, tx, event.KeyID)
		}
		return "", nil
	}
	if event.ProbeUntil != nil {
		switch {
		case event.Signal.success():
			return "", changeOutcomeState(ctx, tx, event, state, "ACTIVE", "probe_success", nil,
				"channel_key.auto_recover", channelRow.Name, keyName, fields{"previousState": state, "reason": "probe_success"})
		case matched == nil || matched.Action == "NONE":
			return "", releaseOwnedProbe(ctx, tx, event.KeyID)
		default:
			// Probe failure immediately applies its matched disable rule.
			return disableOutcome(ctx, tx, event, state, channelRow.Name, keyName, *matched, 1, canDisable)
		}
	}
	fingerprint, err := policy.fingerprint()
	if err != nil {
		return "", err
	}
	updated, err := outcomeCounters(ctx, tx, event, policy, fingerprint, matched)
	if err != nil {
		return "", err
	}
	if matched != nil && matched.Action != "NONE" && len(updated[matched.ID].Times) >= matched.Threshold {
		return disableOutcome(ctx, tx, event, state, channelRow.Name, keyName, *matched, matched.Threshold, canDisable)
	}
	if len(updated) == 0 {
		return "", clearCounters(ctx, tx, event.KeyID)
	}
	raw, err := json.Marshal(keyHealthState{Counters: updated})
	if err != nil {
		return "", err
	}
	_, err = tx.ExecContext(ctx, `insert into channel_key_health(key_id,policy_revision,policy_scope,rule_counters) values($1,$2,$3,$4)
  on conflict(key_id) do update set policy_revision=excluded.policy_revision,policy_scope=excluded.policy_scope,
    rule_counters=excluded.rule_counters,auth_failure_streak=0,recent_failures='[]'`,
		event.KeyID, fingerprint, policy.Scope, string(raw))
	return "", err
}

type keyHealthState struct {
	Counters map[string]keyCounter `json:"counters"`
}

func outcomeCounters(ctx context.Context, tx *sql.Tx, event outcomeEvent, policy keyRules, fingerprint int64, matched *ruleMatch) (map[string]keyCounter, error) {
	var raw []byte
	var revision int64
	err := tx.QueryRowContext(ctx, `select policy_revision,rule_counters from channel_key_health where key_id=$1 and policy_scope=$2`,
		event.KeyID, policy.Scope).Scan(&revision, &raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	var counters map[string]keyCounter
	if revision == fingerprint {
		var stored keyHealthState
		if json.Unmarshal(raw, &stored) == nil {
			counters = stored.Counters
		}
	} else if revision == policy.Revision {
		// Older Go builds used the policy version and stored the counter map directly.
		if json.Unmarshal(raw, &counters) != nil {
			counters = nil
		}
	}
	updated := make(map[string]keyCounter)
	for _, rule := range policy.Rules {
		if event.Signal.success() && rule.Streak {
			continue
		}
		cutoff := event.ObservedAt - int64(rule.WindowMinutes)*60000
		times := slices.DeleteFunc(counters[rule.ID].Times, func(t int64) bool { return t <= cutoff })
		if matched != nil && matched.Action != "NONE" && matched.ID == rule.ID {
			times = append(times, event.ObservedAt)
		}
		if len(times) > 0 {
			updated[rule.ID] = keyCounter{times}
		}
	}
	return updated, nil
}

func disableOutcome(ctx context.Context, tx *sql.Tx, event outcomeEvent, previous, channelName, keyName string, match ruleMatch, count int, canDisable bool) (string, error) {
	if !canDisable {
		return "", errWaitForReaders
	}
	next := "AUTO_" + match.Action
	message := fmt.Sprintf("%s %d 次", match.Name, count)
	reason := message
	if event.ProbeUntil != nil {
		reason = match.Name + " 探测失败"
	}
	details := fields{
		"reason": match.ID, "message": message, "ruleId": match.ID, "ruleName": match.Name,
		"matchedPattern": match.Pattern, "count": count, "threshold": match.Threshold, "action": match.Action,
	}
	var until *int64
	if next == "AUTO_TEMPORARY" {
		expires := event.ObservedAt + int64(*match.DisableMinutes)*60000
		until = &expires
		details["disableUntil"] = expires
	}
	if event.Signal.HTTPStatus != 0 {
		details["httpStatus"] = event.Signal.HTTPStatus
		if event.Signal.UpstreamCode != "" {
			details["upstreamErrorCode"] = requestlog.Clip(requestlog.ScrubError(event.Signal.UpstreamCode), 200)
		}
	}
	return match.ID, changeOutcomeState(ctx, tx, event, previous, next, httpapi.Clip(reason, 40), until,
		"channel_key.auto_disable", channelName, keyName, details)
}

func clearCounters(ctx context.Context, tx *sql.Tx, id string) error {
	_, err := tx.ExecContext(ctx, "delete from channel_key_health where key_id=$1", id)
	return err
}

func releaseOwnedProbe(ctx context.Context, tx *sql.Tx, id string) error {
	_, err := tx.ExecContext(ctx, "update channel_keys set probe_until=null where id=$1", id)
	return err
}

func changeOutcomeState(ctx context.Context, tx *sql.Tx, event outcomeEvent, previous, next, reason string, until *int64, action, channelName, keyName string, details fields) error {
	_, err := tx.ExecContext(ctx, `update channel_keys set state=$2::text,auto_disable_reason=case when $2::text='ACTIVE' then null else $3 end,
  auto_disable_until=$4,auto_disabled_at=case when $2::text='ACTIVE' then null else $5::bigint end,
  probe_until=null,state_version=state_version+1,updated_at=$5::bigint where id=$1`,
		event.KeyID, next, reason, until, event.ObservedAt)
	if err != nil {
		return err
	}
	if err := clearCounters(ctx, tx, event.KeyID); err != nil {
		return err
	}
	if previous != next {
		if err := notification.KeyChange(ctx, tx, event.KeyID, previous, reason); err != nil {
			return err
		}
	}
	details["channelId"], details["channelName"] = event.ChannelID, channelName
	details["keyId"], details["keyName"], details["state"] = event.KeyID, keyName, next
	raw, err := json.Marshal(details)
	if err != nil {
		return err
	}
	requestID := event.RequestID
	if requestID == "" {
		requestID = event.ID
	}
	_, err = tx.ExecContext(ctx, `insert into admin_audit_logs(actor,action,method,path,status_code,result,request_id,created_at,details)
  values('system',$1,'AUTO',$2,200,'success',$3,$4,$5)`, action, "/admin/api/channels/"+event.ChannelID+"/keys/"+event.KeyID,
		requestlog.Clip(requestID, 64), event.ObservedAt, string(raw))
	return err
}
