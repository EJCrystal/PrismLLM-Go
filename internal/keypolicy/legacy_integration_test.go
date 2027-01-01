package keypolicy

import (
	"encoding/json"
	"testing"
)

func TestReplayLegacyOutcomeAndProbe(t *testing.T) {
	s := setupOutcomeJournal(t, 2)
	execOutcomeSQL(t, s.db, "update channel_keys set config_version=7")
	replay := func(payload string) {
		t.Helper()
		if err := s.ReplayLegacy(t.Context(), json.RawMessage(payload)); err != nil {
			t.Fatal(err)
		}
	}
	const failure = `{"kind":"outcome","id":"envelope-a","outcomeReceiptId":"first-failure","createdAt":1000,
  "channelId":"channel","keyId":"first","signalType":"response","httpStatus":401,"responseBody":"denied"}`
	replay(failure)
	replay(failure)
	scalarOutcome(t, s.db, "ACTIVE", "select state from channel_keys where id='first'")
	scalarOutcome(t, s.db, 1, "select count(*) from durable_key_outcome_receipts where event_id='first-failure'")
	replay(`{"kind":"outcome","outcomeReceiptId":"second-failure","createdAt":1100,
  "channelId":"channel","keyId":"first","signalType":"response","httpStatus":401}`)
	scalarOutcome(t, s.db, "AUTO_PERMANENT", "select state from channel_keys where id='first'")
	execOutcomeSQL(t, s.db, "update channel_keys set state='AUTO_TEMPORARY',auto_disable_until=1500,probe_until=2500,state_version=2 where id='other'")
	replay(`{"kind":"outcome","outcomeReceiptId":"stale","createdAt":2000,
  "channelId":"channel","keyId":"other","signalType":"success","probeUntil":2400,
  "probeChannelId":"channel","probeKeyId":"other","probeStateVersion":2}`)
	scalarOutcome(t, s.db, 2500, "select probe_until from channel_keys where id='other'")
	replay(`{"kind":"outcome","outcomeReceiptId":"ignored","createdAt":2000,
  "channelId":"channel","keyId":"other","signalType":"ignored","probeUntil":2500,
  "probeChannelId":"channel","probeKeyId":"other","probeStateVersion":2}`)
	scalarOutcome(t, s.db, true, "select probe_until is null and state='AUTO_TEMPORARY' from channel_keys where id='other'")
	execOutcomeSQL(t, s.db, "update channel_keys set probe_until=4500,state_version=3 where id='other'")
	const probe = `{"kind":"outcome","outcomeReceiptId":"success","createdAt":3000,"requestId":"original",
  "channelId":"channel","keyId":"other","signalType":"success","probeUntil":4500,
  "probeChannelId":"channel","probeKeyId":"other","probeStateVersion":3}`
	replay(probe)
	replay(probe)
	scalarOutcome(t, s.db, true, "select state='ACTIVE' and probe_until is null and state_version=4 from channel_keys where id='other'")
	scalarOutcome(t, s.db, 1, "select count(*) from admin_audit_logs where request_id='original' and action='channel_key.auto_recover' and created_at=3000")
	scalarOutcome(t, s.db, 5, "select count(*) from durable_key_outcome_receipts")
}
