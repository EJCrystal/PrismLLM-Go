package keypolicy

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func setupOutcomeJournal(t *testing.T, threshold int) *Service {
	t.Helper()
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	db := testdb.Open(t)
	vault, err := credential.New(bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(db, vault)
	if err != nil {
		t.Fatal(err)
	}
	execOutcomeSQL(t, db, "insert into channels(id,name,base_url,created_at,updated_at) values ('channel','Channel','https://example.invalid',1,1)")
	for _, key := range []string{"first", "other"} {
		execOutcomeSQL(t, db, "insert into channel_keys(id,channel_id,name,credential_ciphertext,credential_nonce,credential_key_version,created_at,updated_at,state) values ($1,'channel',$1,'','',1,1,1,'ACTIVE')", key)
	}
	policy := []map[string]any{{"id": "credential_failed", "name": "凭据失效", "statusCodes": []int{401}, "threshold": threshold, "action": "PERMANENT", "requestAction": "FAIL_FAST"}}
	raw, err := json.Marshal(policy)
	if err != nil {
		t.Fatal(err)
	}
	execOutcomeSQL(t, db, "update key_auto_disable_settings set enabled=true,rules=$1", string(raw))
	return s
}

func execOutcomeSQL(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func scalarOutcome[T comparable](t *testing.T, db *sql.DB, want T, query string, args ...any) {
	t.Helper()
	var got T
	if err := db.QueryRowContext(t.Context(), query, args...).Scan(&got); err != nil || got != want {
		t.Fatalf("%s: got %v, want %v (%v)", query, got, want, err)
	}
}

func keyOutcomeEvent(id, key string, status int) outcomeEvent {
	event := outcomeEvent{ID: id, ChannelID: "channel", KeyID: key, RequestID: "test-request", ObservedAt: time.Now().UnixMilli()}
	if status != 0 {
		event.Signal = outcomeSignal{ErrorCode: "upstream_error", HTTPStatus: status}
	}
	return event
}

func TestRecoverExpiredSkipsPendingAndLeasedKeys(t *testing.T) {
	s := setupOutcomeJournal(t, 3)
	now := time.Now()
	execOutcomeSQL(t, s.db, "update channel_keys set state='AUTO_TEMPORARY',auto_disable_until=$1,probe_until=$2,state_version=1", now.UnixMilli()-1, now.UnixMilli()+1)
	if err := s.journal.append(keyOutcomeEvent(store.NewID(), "other", 401)); err != nil {
		t.Fatal(err)
	}
	if keys, err := s.RecoverExpired(t.Context(), now); err != nil || len(keys) != 0 {
		t.Fatalf("recovery during probe lease = %+v, %v", keys, err)
	}
	keys, err := s.RecoverExpired(t.Context(), now.Add(time.Second))
	if err != nil || len(keys) != 1 || keys[0].KeyID != "first" {
		t.Fatalf("expired keys = %+v, %v", keys, err)
	}
	scalarOutcome(t, s.db, true, "select state='ACTIVE' and auto_disable_until is null and probe_until is null and state_version=2 from channel_keys where id='first'")
	scalarOutcome(t, s.db, "AUTO_TEMPORARY", "select state from channel_keys where id='other'")
	scalarOutcome(t, s.db, 1, "select count(*) from admin_audit_logs where action='channel_key.auto_recover' and details::jsonb->>'reason'='expired'")
}

func TestOutcomeReplayRestartsInOrder(t *testing.T) {
	s := setupOutcomeJournal(t, 8)
	first := keyOutcomeEvent(store.NewID(), "first", 401)
	second := keyOutcomeEvent(store.NewID(), "first", 401)
	other := keyOutcomeEvent(store.NewID(), "other", 401)
	for _, event := range []outcomeEvent{first, second, other} {
		if err := s.journal.append(event); err != nil {
			t.Fatal(err)
		}
	}
	entries, err := os.ReadDir(s.journal.dir)
	if err != nil || len(entries) != 3 {
		t.Fatalf("journal files: %v (%v)", entries, err)
	}
	envelope, err := os.ReadFile(filepath.Join(s.journal.dir, entries[0].Name()))
	if err != nil || bytes.Contains(envelope, []byte(first.RequestID)) {
		t.Fatalf("event should be encrypted (%v)", err)
	}
	execOutcomeSQL(t, s.db, "alter table durable_key_outcome_receipts add constraint hold_first check (event_id <> '"+first.ID+"') not valid")
	restarted, err := New(s.db, s.journal.vault)
	if err != nil {
		t.Fatal(err)
	}
	if !restarted.Pending("first") || !restarted.Pending("other") || restarted.AcquireCandidate("first") != nil {
		t.Fatal("restarted queue must block candidates before replay")
	}
	restarted.replayPending(t.Context())
	if !restarted.Pending("first") || restarted.Pending("other") {
		t.Fatal("a failed outcome should block only subsequent events for its key")
	}
	scalarOutcome(t, s.db, 1, "select count(*) from durable_key_outcome_receipts")
	scalarOutcome(t, s.db, 1, "select count(*) from durable_key_outcome_receipts where event_id=$1", other.ID)
	execOutcomeSQL(t, s.db, "alter table durable_key_outcome_receipts drop constraint hold_first")
	restarted.replayPending(t.Context())
	if restarted.Pending("first") {
		t.Fatal("fixed outcomes should be confirmed")
	}
	scalarOutcome(t, s.db, 3, "select count(*) from durable_key_outcome_receipts")
	scalarOutcome(t, s.db, 2, "select jsonb_array_length(rule_counters::jsonb->'counters'->'credential_failed'->'timestamps') from channel_key_health where key_id='first'")
	// A crash after COMMIT but before removing either journal file must not count it again.
	if err := restarted.journal.append(first); err != nil {
		t.Fatal(err)
	}
	restarted.replayPending(t.Context())
	scalarOutcome(t, s.db, 3, "select count(*) from durable_key_outcome_receipts")
	scalarOutcome(t, s.db, 2, "select jsonb_array_length(rule_counters::jsonb->'counters'->'credential_failed'->'timestamps') from channel_key_health where key_id='first'")
}

func TestOutcomeDefersDisableWhileCandidateInFlight(t *testing.T) {
	s := setupOutcomeJournal(t, 1)
	candidate := routing.Candidate{Channel: &channel.Channel{ID: "channel"}, Key: &channel.Key{ID: "first", State: "ACTIVE"}}
	active := s.AcquireCandidate("first")
	finish := s.AcquireCandidate("first")
	if active == nil || finish == nil {
		t.Fatal("both readers should be admitted")
	}
	defer active()
	defer finish()
	attempt := requestlog.Attempt{ErrorCode: "upstream_error", UpstreamErrorStatusCode: 401, Retryable: true}
	if err := s.FinishOutcome(t.Context(), candidate, &attempt, "", "test-request", finish); err != nil {
		t.Fatal(err)
	}
	if attempt.Retryable || !s.Pending("first") || s.AcquireCandidate("first") != nil {
		t.Fatal("fail-fast must apply to the current attempt with state change deferred and new admissions blocked")
	}
	scalarOutcome(t, s.db, 0, "select count(*) from durable_key_outcome_receipts")
	scalarOutcome(t, s.db, "ACTIVE", "select state from channel_keys where id='first'")
	active()
	if err := s.replayKey(t.Context(), "first"); err != nil {
		t.Fatal(err)
	}
	scalarOutcome(t, s.db, "AUTO_PERMANENT", "select state from channel_keys where id='first'")
	scalarOutcome(t, s.db, 1, "select count(*) from durable_key_outcome_receipts")
	scalarOutcome(t, s.db, 1, "select count(*) from admin_audit_logs where action='channel_key.auto_disable' and request_id='test-request'")
}

func TestOutcomeClassifiesUpstreamSignals(t *testing.T) {
	s := setupOutcomeJournal(t, 1)
	execOutcomeSQL(t, s.db, "update key_auto_disable_settings set rules=$1", `[{"id":"transport","name":"传输失败","includeTransportFailures":true,"bodyPatterns":["wire timeout"],"action":"PERMANENT","requestAction":"FAIL_FAST"},
		{"id":"http_response","name":"流内失败","statusCodes":[200],"bodyPatterns":["try another"],"action":"PERMANENT","requestAction":"FAILOVER"}]`)
	c := routing.Candidate{Channel: &channel.Channel{ID: "channel"}, Key: &channel.Key{ID: "first", State: "ACTIVE"}}
	for _, code := range []string{"protocol_conversion_failed", "upstream_invalid_response", "invalid_websocket_event", "upstream_websocket_closed", "client_disconnect"} {
		a := requestlog.Attempt{StatusCode: 200, ErrorCode: code, ErrorMessage: "wire timeout", Retryable: true}
		if err := s.RecordOutcome(t.Context(), c, &a, ""); err != nil {
			t.Fatal(err)
		}
		if !a.Retryable || s.Pending(c.Key.ID) {
			t.Fatalf("ignored error changed key outcome or retry policy: %+v", a)
		}
	}
	scalarOutcome(t, s.db, 0, "select count(*) from durable_key_outcome_receipts")
	a := requestlog.Attempt{StatusCode: 200, ErrorCode: "upstream_timeout", ErrorMessage: "wire timeout", Retryable: true}
	if err := s.RecordOutcome(t.Context(), c, &a, "unrelated response body"); err != nil {
		t.Fatal(err)
	}
	if a.Retryable {
		t.Fatal("transport error did not apply FAIL_FAST")
	}
	scalarOutcome(t, s.db, "AUTO_PERMANENT", "select state from channel_keys where id='first'")
	c.Key = &channel.Key{ID: "other", State: "ACTIVE"}
	a = requestlog.Attempt{StatusCode: 200, UpstreamErrorStatusCode: 429, ErrorCode: "upstream_error"}
	if err := s.RecordOutcome(t.Context(), c, &a, "try another"); err != nil {
		t.Fatal(err)
	}
	if !a.Retryable {
		t.Fatal("stream envelope did not match actual HTTP 200")
	}
	scalarOutcome(t, s.db, "AUTO_PERMANENT", "select state from channel_keys where id='other'")
	scalarOutcome(t, s.db, 2, "select count(*) from durable_key_outcome_receipts")
}

func TestLegacyGlobalPolicyMigration(t *testing.T) {
	s := setupOutcomeJournal(t, 1)
	legacy := defaultKeyPolicyRules()[1:]
	legacy[1].(fields)["bodyPatterns"] = []string{`account[^\n]{0,40}(disabled|suspended|deactivated)`, `\bbilling\b`, `\bpayment\b`}
	custom := legacy[0].(fields)
	for _, fixture := range []struct {
		threshold int
		firstRule string
		revision  int64
	}{
		{4, "credential_invalid", 10},
		{2, "insufficient_balance", 11},
	} {
		custom["threshold"] = fixture.threshold
		raw, err := json.Marshal(legacy)
		if err != nil {
			t.Fatal(err)
		}
		execOutcomeSQL(t, s.db, "update key_auto_disable_settings set rules=$1, revision=10, updated_at=1", string(raw))
		for range 2 {
			got, err := s.Global(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			if got["revision"] != fixture.revision || got["rules"].([]any)[0].(fields)["id"] != fixture.firstRule {
				t.Fatalf("unexpected rules or revision for threshold %d: %+v", fixture.threshold, got)
			}
		}
		scalarOutcome(t, s.db, fixture.firstRule, "select rules::jsonb->0->>'id' from key_auto_disable_settings")
		scalarOutcome(t, s.db, fixture.revision, "select revision from key_auto_disable_settings")
	}
}

func TestLegacyGlobalPolicySettingsRequest(t *testing.T) {
	s := setupOutcomeJournal(t, 1)
	res := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPut, "/admin/api/key-auto-disable-settings", strings.NewReader(`{"enabled":true,"authFailureThreshold":7,"failureThreshold":31,"failureWindowMinutes":12}`))
	s.settings(res, req)
	if res.Code != http.StatusOK {
		t.Fatalf("unexpected settings response %d: %s", res.Code, res.Body.String())
	}
	var response struct {
		Rules                                                        []ruleCondition
		AuthFailureThreshold, FailureThreshold, FailureWindowMinutes int
	}
	if err := json.Unmarshal(res.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response.AuthFailureThreshold != 7 || response.FailureThreshold != 31 || response.FailureWindowMinutes != 12 || len(response.Rules) != 2 ||
		response.Rules[0].ID != "legacy_auth_streak" || response.Rules[0].WindowMinutes != 1440 ||
		response.Rules[1].ID != "legacy_failure_window" || !response.Rules[1].IncludeTransportFailures || response.Rules[1].Streak {
		t.Fatalf("unexpected translated rules and thresholds: %+v", response)
	}
	scalarOutcome(t, s.db, 7, "select auth_failure_threshold from key_auto_disable_settings")
	scalarOutcome(t, s.db, 31, "select failure_threshold from key_auto_disable_settings")
	scalarOutcome(t, s.db, 12, "select failure_window_minutes from key_auto_disable_settings")
}

func TestOutcomeKeepsProbeUntilReplayAndAcknowledgesStaleEvent(t *testing.T) {
	s := setupOutcomeJournal(t, 8)
	now := time.Now().UnixMilli()
	// Model an existing lease which has already expired by the time we replay.
	until := now - 100
	execOutcomeSQL(t, s.db, "update channel_keys set state='AUTO_TEMPORARY',auto_disable_until=$1,probe_until=$2,state_version=1 where id='first'", now-200, until)
	execOutcomeSQL(t, s.db, "alter table admin_audit_logs add constraint hold_probe check (action <> 'channel_key.auto_recover') not valid")
	probe := channel.Key{ID: "first", State: "AUTO_TEMPORARY", StateVersion: 1, ProbeUntil: &until}
	candidate := routing.Candidate{Channel: &channel.Channel{ID: "channel"}, Key: &probe}
	if err := s.RecordOutcome(t.Context(), candidate, &requestlog.Attempt{}, ""); err == nil {
		t.Fatal("expected an audit failure")
	}
	if err := s.ReleaseProbe(t.Context(), "channel", probe); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.LeaseProbe(t.Context(), "channel", &probe); ok || err != nil {
		t.Fatalf("pending probe reclaimed: %v (%v)", ok, err)
	}
	scalarOutcome(t, s.db, until, "select probe_until from channel_keys where id='first'")
	scalarOutcome(t, s.db, 0, "select count(*) from durable_key_outcome_receipts")
	execOutcomeSQL(t, s.db, "alter table admin_audit_logs drop constraint hold_probe")
	if err := s.replayKey(t.Context(), "first"); err != nil {
		t.Fatal(err)
	}
	scalarOutcome(t, s.db, "ACTIVE", "select state from channel_keys where id='first'")
	scalarOutcome(t, s.db, true, "select probe_until is null from channel_keys where id='first'")
	scalarOutcome(t, s.db, 1, "select count(*) from durable_key_outcome_receipts")
	stale := keyOutcomeEvent(store.NewID(), "first", 401)
	if err := s.journal.append(stale); err != nil {
		t.Fatal(err)
	}
	s.replayPending(t.Context())
	scalarOutcome(t, s.db, 1, "select count(*) from durable_key_outcome_receipts where event_id=$1", stale.ID)
	scalarOutcome(t, s.db, 0, "select count(*) from channel_key_health where key_id='first'")
}

func TestOutcomeFlushesInOrderAfterStorageRecovers(t *testing.T) {
	s := setupOutcomeJournal(t, 8)
	if err := os.Remove(s.journal.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.journal.dir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	failure := keyOutcomeEvent(store.NewID(), "first", 401)
	success := keyOutcomeEvent(store.NewID(), "first", 0)
	for _, event := range []outcomeEvent{failure, success} {
		if err := s.journal.append(event); err == nil {
			t.Fatal("expected journal backing file to block writes")
		}
	}
	if status := s.Storage(); status.Ready || status.Pending != 2 || status.Unpersisted != 2 {
		t.Fatalf("unexpected degraded storage status: %+v", status)
	}
	if s.AcquireCandidate("first") != nil {
		t.Fatal("unpersisted outcomes must block new candidates")
	}
	if err := os.Remove(s.journal.dir); err != nil {
		t.Fatal(err)
	}
	s.journal.refresh()
	s.journal.flush()
	if status := s.Storage(); !status.Ready || status.Pending != 2 || status.Unpersisted != 0 {
		t.Fatalf("unexpected recovered storage status: %+v", status)
	}
	restarted, err := New(s.db, s.journal.vault)
	if err != nil {
		t.Fatal(err)
	}
	if err := restarted.replayKey(t.Context(), "first"); err != nil {
		t.Fatal(err)
	}
	if restarted.Pending("first") {
		t.Fatal("recovered outcomes should be confirmed")
	}
	scalarOutcome(t, s.db, 2, "select count(*) from durable_key_outcome_receipts")
	// A success must reset the streak accumulated by the first event.
	scalarOutcome(t, s.db, 0, "select count(*) from channel_key_health where key_id='first'")
}

func TestOutcomeRetainsKotlinAndLegacyGoCounters(t *testing.T) {
	s := setupOutcomeJournal(t, 2)
	const base = `{"id":"html","name":"<x>&',\\u2028\u2028\u2029","bodyPatterns":["a<.*>z"],"action":"NONE"}`
	// Generated by Kotlin's ResolvedKeyDisablePolicy for this override and the fixture's global policy.
	const fingerprint int64 = 341677176778658571
	const priorVersion int64 = 7
	execOutcomeSQL(t, s.db, "update channels set key_disable_policy=$1,key_disable_policy_revision=$2 where id='channel'",
		`{"rules":[`+base+`]}`, priorVersion)
	first := keyOutcomeEvent(store.NewID(), "first", 401)
	other := keyOutcomeEvent(store.NewID(), "other", 401)
	timestamp := first.ObservedAt - 1000
	for _, row := range []struct {
		key     string
		version int64
		query   string
	}{
		{"first", fingerprint, `jsonb_build_object('counters',jsonb_build_object('credential_failed',jsonb_build_object('timestamps',jsonb_build_array($3::bigint))))`},
		{"other", priorVersion << 32, `jsonb_build_object('credential_failed',jsonb_build_object('timestamps',jsonb_build_array($3::bigint)))`},
	} {
		execOutcomeSQL(t, s.db, `insert into channel_key_health(key_id,policy_revision,policy_scope,rule_counters)
		values($1,$2,'channel:channel',(`+row.query+`)::text)`, row.key, row.version, timestamp)
	}
	// Revision changes caused by re-saving identical Kotlin settings preserve counts.
	execOutcomeSQL(t, s.db, "update channels set key_disable_policy_revision=key_disable_policy_revision+1 where id='channel'")
	if err := s.confirmOutcome(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	scalarOutcome(t, s.db, "AUTO_PERMANENT", "select state from channel_keys where id='first'")
	execOutcomeSQL(t, s.db, "update channels set key_disable_policy_revision=$1 where id='channel'", priorVersion)
	if err := s.confirmOutcome(t.Context(), other); err != nil {
		t.Fatal(err)
	}
	scalarOutcome(t, s.db, "AUTO_PERMANENT", "select state from channel_keys where id='other'")
}

func TestOutcomeDropsCountersWhenEffectivePolicyChanges(t *testing.T) {
	s := setupOutcomeJournal(t, 2)
	const originalFingerprint int64 = 7162473028408651213
	first := keyOutcomeEvent(store.NewID(), "first", 401)
	execOutcomeSQL(t, s.db, `insert into channel_key_health(key_id,policy_revision,policy_scope,rule_counters)
	 values('first',$1,'global',jsonb_build_object('counters',jsonb_build_object('credential_failed',jsonb_build_object('timestamps',jsonb_build_array($2::bigint))))::text)`,
		originalFingerprint, first.ObservedAt-1000)
	execOutcomeSQL(t, s.db, `update key_auto_disable_settings set rules=replace(rules,'FAIL_FAST','DEFAULT') where id=1`)
	if err := s.confirmOutcome(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	scalarOutcome(t, s.db, "ACTIVE", "select state from channel_keys where id='first'")
	scalarOutcome(t, s.db, true, "select policy_revision<>$1 from channel_key_health where key_id='first'", originalFingerprint)
	scalarOutcome(t, s.db, first.ObservedAt, `select (rule_counters::jsonb#>>'{counters,credential_failed,timestamps,0}')::bigint
	 from channel_key_health where key_id='first'`)
	scalarOutcome(t, s.db, 1, `select jsonb_array_length(rule_counters::jsonb#>'{counters,credential_failed,timestamps}')
	 from channel_key_health where key_id='first'`)
}

func TestOutcomeDisableAndRecoveryAuditMetadata(t *testing.T) {
	s := setupOutcomeJournal(t, 2)
	const rules = `[{"id":"quota","name":"额度不足","statusCodes":[429],"bodyPatterns":["insufficient"],"threshold":2,"action":"TEMPORARY","disableMinutes":1}]`
	execOutcomeSQL(t, s.db, "update key_auto_disable_settings set rules=$1 where id=1", rules)
	event := keyOutcomeEvent(store.NewID(), "first", 429)
	event.Signal.Body = "insufficient: raw response must stay out of audit"
	event.Signal.UpstreamCode = "quota_exceeded"
	event.RequestID = "normal-disable"
	if err := s.confirmOutcome(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	event.ID = store.NewID()
	if err := s.confirmOutcome(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	scalarOutcome(t, s.db, "额度不足 2 次", "select auto_disable_reason from channel_keys where id='first'")
	scalarOutcome(t, s.db, true, `select details::jsonb = jsonb_build_object('channelId','channel','channelName','Channel',
	'keyId','first','keyName','first','reason','quota','message','额度不足 2 次','ruleId','quota','ruleName','额度不足',
	'matchedPattern','insufficient','count',2,'threshold',2,'action','TEMPORARY','state','AUTO_TEMPORARY',
	'disableUntil',$1::bigint,'httpStatus',429,'upstreamErrorCode','quota_exceeded')
	from admin_audit_logs where action='channel_key.auto_disable' and request_id='normal-disable'`, event.ObservedAt+60000)
	event.ObservedAt += 60001
	probeUntil := event.ObservedAt + 60000
	execOutcomeSQL(t, s.db, "update channel_keys set probe_until=$1,state_version=state_version+1 where id='first'", probeUntil)
	event.ID, event.RequestID = store.NewID(), "failed-probe"
	event.ProbeUntil, event.StateVersion = &probeUntil, 2
	if err := s.confirmOutcome(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	scalarOutcome(t, s.db, "额度不足 探测失败", "select auto_disable_reason from channel_keys where id='first'")
	scalarOutcome(t, s.db, true, `select details::jsonb @> '{"message":"额度不足 1 次","count":1,"threshold":2}'::jsonb
	 from admin_audit_logs where action='channel_key.auto_disable' and request_id='failed-probe'`)
	event.ObservedAt += 60001
	probeUntil = event.ObservedAt + 60000
	execOutcomeSQL(t, s.db, "update channel_keys set probe_until=$1,state_version=state_version+1 where id='first'", probeUntil)
	event.ID, event.RequestID = store.NewID(), "successful-probe"
	event.StateVersion, event.Signal = 4, outcomeSignal{}
	if err := s.confirmOutcome(t.Context(), event); err != nil {
		t.Fatal(err)
	}
	scalarOutcome(t, s.db, true, `select state='ACTIVE' and auto_disable_reason is null from channel_keys where id='first'`)
	scalarOutcome(t, s.db, true, `select details::jsonb = '{"channelId":"channel","channelName":"Channel","keyId":"first","keyName":"first",
	"previousState":"AUTO_TEMPORARY","state":"ACTIVE","reason":"probe_success"}'::jsonb
	from admin_audit_logs where action='channel_key.auto_recover' and request_id='successful-probe'`)
}
