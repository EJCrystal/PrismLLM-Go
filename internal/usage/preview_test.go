package usage

import (
	"maps"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestQuotaPreviewPendingAndSettledWindows(t *testing.T) {
	db := testdb.Open(t)
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	ctx := t.Context()
	vault, err := credential.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	s := New(db, vault, nil, func() { t.Error("preview wrote a request log") })
	now := time.Date(2026, time.January, 2, 0, 30, 0, 0, time.UTC)
	period, resetAt, err := config.DailyWindow(now, "America/Los_Angeles", "04:00")
	if err != nil {
		t.Fatal(err)
	}
	queries := []string{
		"insert into client_keys (id,name,key_hash,key_prefix,created_at) values ('caller','Caller','hash','test',1)",
		"insert into channels (id,name,base_url,created_at,updated_at) values ('channel','Channel','https://example.invalid',1,1)",
		"insert into channel_keys (id,channel_id,name,credential_ciphertext,credential_nonce,credential_key_version,created_at,updated_at,state) values ('upstream','channel','Upstream','','',1,1,1,'ACTIVE')",
	}
	for _, q := range queries {
		if _, err := db.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	const revision = 2
	one, cost := int64(1), "1.00000001"
	limits := channel.Limits{Active: true, DailyTokenLimit: &one, DailyRequestLimit: &one, DailyUSDLimit: &cost,
		DailyResetTimezone: "America/Los_Angeles", DailyResetTime: "04:00", ResetRevision: revision}
	caller := Lease{KeyID: "caller", Period: period, Revision: revision, ResetAt: resetAt}
	upstream := Lease{KeyID: "upstream", Channel: true, Period: period, Revision: revision, ResetAt: resetAt}
	targets := []QuotaTarget{{ID: caller.KeyID, Limits: limits}, {ID: upstream.KeyID, Channel: true, Limits: limits}}
	check := func(want map[string]string) {
		t.Helper()
		got, err := s.Preview(ctx, targets, now)
		if err != nil || !maps.Equal(got, want) {
			t.Fatalf("preview = %v, %v; want %v", got, err, want)
		}
	}
	event := usageEvent{
		ID: "current", Client: caller,
		Log:     requestlog.Entry{UsageKnown: true, Usage: protocol.Usage{Total: 1, Fields: protocol.UsageTotal}},
		Charges: []Charge{{Lease: upstream, Tokens: 1, Cost: cost}},
	}
	previous := event
	previous.ID = "previous"
	previous.Client.Period--
	// A different revision under the same reset date is also obsolete.
	previous.Charges = []Charge{{Lease: upstream, Tokens: 10}}
	previous.Charges[0].Lease.Revision--
	if err := s.writeEvent(previous); err != nil {
		t.Fatal(err)
	}
	check(nil)
	if err := s.writeEvent(event); err != nil {
		t.Fatal(err)
	}
	check(map[string]string{"caller": "quota_pending", "upstream": "quota_pending"})
	var receipts int
	if err := db.QueryRowContext(ctx, "select count(*) from durable_quota_receipts").Scan(&receipts); err != nil || receipts != 0 {
		t.Fatalf("preview created %d receipts, error %v", receipts, err)
	}
	if _, err := s.apply(ctx, event, false); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, "update channel_key_daily_usage set requests=1 where channel_key_id=$1", upstream.KeyID); err != nil {
		t.Fatal(err)
	}
	check(map[string]string{"caller": "daily_token_quota_exceeded", "upstream": "daily_request_quota_exceeded"})
	if _, err := db.ExecContext(ctx, "update channel_key_daily_usage set requests=0, tokens=0 where channel_key_id=$1", upstream.KeyID); err != nil {
		t.Fatal(err)
	}
	check(map[string]string{"caller": "daily_token_quota_exceeded", "upstream": "daily_cost_quota_exceeded"})
	if _, err := s.readEvent(event.filename()); err != nil {
		t.Fatalf("preview removed the receipt-backed journal event: %v", err)
	}
}
