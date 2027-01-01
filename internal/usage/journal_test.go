package usage

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestUsageJournalReplaysOldAndNewCharges(t *testing.T) {
	db := testdb.Open(t)
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	ctx := t.Context()
	vault, err := credential.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	logged := 0
	svc := New(db, vault, nil, func() { logged++ })
	queries := []string{
		`insert into client_keys (id,name,key_hash,key_prefix,created_at) values ('client','Client','hash','test',1)`,
		`insert into channels (id,name,base_url,created_at,updated_at) values ('channel','Channel','https://example.invalid',1,1)`,
		`insert into channel_keys (id,channel_id,name,credential_ciphertext,credential_nonce,credential_key_version,created_at,updated_at,state)
			values ('first','channel','First','','',1,1,1,'ACTIVE'),('second','channel','Second','','',1,1,1,'ACTIVE')`,
	}
	for _, query := range queries {
		if _, err := db.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := db.ExecContext(ctx, `insert into channel_key_rate_limits(key_id,enabled,daily_token_limit,updated_at)
		values ('first',true,50,1),('second',true,50,1)`); err != nil {
		t.Fatal(err)
	}
	period, _, err := config.DailyWindow(time.Now(), "UTC", "00:00")
	if err != nil {
		t.Fatal(err)
	}
	client := Lease{KeyID: "client", Period: period}
	first := Lease{KeyID: "first", Channel: true, Period: period}
	second := Lease{KeyID: "second", Channel: true, Period: period}
	entry := func(id string, tokens int64, cost string) requestlog.Entry {
		return requestlog.Entry{RequestID: id, Alias: "alias", Protocol: protocol.Chat, CreatedAt: 1,
			StatusCode: 200, Usage: protocol.Usage{Total: tokens}, UsageKnown: true, Cost: cost}
	}
	old := usageEvent{ID: "old", Log: entry("old", 5, "0.125"), Client: client, Upstream: first, QuotaOnly: true}
	current := usageEvent{ID: "current", Log: entry("current", 10, "0.5"), Client: client, Charges: []Charge{
		{Lease: second, Tokens: 7, Cost: "0.375"},
		{Lease: first, Tokens: 3, Cost: "0.125"},
	}}
	for _, event := range []usageEvent{old, current} {
		if err := svc.writeEvent(event); err != nil {
			t.Fatal(err)
		}
	}
	for range 2 {
		if lease, err := svc.Reserve(ctx, second.KeyID, true); err != nil || lease.Blocked {
			t.Fatalf("reserve second: %+v, %v", lease, err)
		}
	}
	assertCharge := func(lease Lease, wantTokens int64, wantCost string) {
		t.Helper()
		table, column := lease.ledger()
		query := fmt.Sprintf("select tokens,usd_cost=$2 from %s where %s=$1 and period=$3", table, column)
		var tokens int64
		var exactCost bool
		if err := db.QueryRowContext(ctx, query, lease.KeyID, wantCost, lease.Period).Scan(&tokens, &exactCost); err != nil {
			t.Fatal(err)
		}
		if tokens != wantTokens || !exactCost {
			t.Fatalf("charge for %s = %d tokens (want %d), correct cost %s = %t", lease.KeyID, tokens, wantTokens, wantCost, exactCost)
		}
	}
	assertCharge(second, 7, "0.375")
	blocked, err := svc.pendingQuota(ctx, map[quotaWindow]bool{window(first): true, window(second): true, window(client): true})
	if err != nil || len(blocked) != 2 || blocked[first.KeyID] == "" || blocked[client.KeyID] == "" {
		t.Fatalf("pending windows after partial replay = %v, %v", blocked, err)
	}
	// Unlimited clients still settle their own pending usage before admission.
	if _, err := svc.Reserve(ctx, client.KeyID, false); err != nil {
		t.Fatal(err)
	}
	assertCharge(client, 15, "0.625")
	if logged != 0 {
		t.Fatalf("admission replay wrote %d logs", logged)
	}
	if err := svc.replayPending(ctx); err != nil {
		t.Fatal(err)
	}
	if err := svc.writeEvent(current); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Reserve(ctx, second.KeyID, true); err != nil {
		t.Fatal(err)
	}
	if err := svc.replayPending(ctx); err != nil {
		t.Fatal(err)
	}
	assertCharge(client, 15, "0.625")
	assertCharge(first, 8, "0.25")
	assertCharge(second, 7, "0.375")
	var replayedTokens, presentFields int
	if err := db.QueryRowContext(ctx, "select total_tokens, num_nonnulls(input_tokens,output_tokens,cached_tokens,cached_write_tokens,reasoning_tokens,total_tokens) from request_logs where request_id='current'").Scan(&replayedTokens, &presentFields); err != nil {
		t.Fatal(err)
	}
	if replayedTokens != 10 || presentFields != 6 {
		t.Fatalf("legacy log replayed with %d tokens and %d fields", replayedTokens, presentFields)
	}
	var count int
	if err := db.QueryRowContext(ctx, "select count(*) from request_logs where request_id in ('old','current')").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if logged != 1 || count != 1 {
		t.Fatalf("logs after replay: committed %d, callback %d", count, logged)
	}

	// Simulate a pending event with a broken amount on a different channel,
	// a stale revision and an expired period. Only the current window can block.
	previous, expired := second, second
	previous.Revision--
	expired.Period--
	svc.journal.remember(usageEvent{ID: "mixed", Charges: []Charge{
		{Lease: previous, Cost: "invalid"}, {Lease: expired, Cost: "invalid"},
		{Lease: first, Cost: "invalid"}, {Lease: second, Tokens: 2}, {Lease: second, Tokens: 3},
	}}, false, &svc.dropped)
	if _, err := svc.Reserve(ctx, first.KeyID, true); !errors.Is(err, ErrSettlementPending) {
		t.Fatalf("invalid current charge returned %v", err)
	}
	for range 2 {
		if _, err := svc.Reserve(ctx, second.KeyID, true); err != nil {
			t.Fatal(err)
		}
	}
	assertCharge(second, 12, "0.375")
}

func TestFinishReportsCompletionButChargesAdmissionWindow(t *testing.T) {
	db := testdb.Open(t)
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	ctx := t.Context()
	vault, err := credential.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	svc := New(db, vault, &requestlog.Service{}, func() {})
	if _, err := db.ExecContext(ctx, `insert into client_keys(id,name,key_hash,key_prefix,created_at) values ('client','Client','hash','test',1)`); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	start := now.Add(-24 * time.Hour)
	period, _, err := config.DailyWindow(start, "UTC", "00:00")
	if err != nil {
		t.Fatal(err)
	}
	entry := requestlog.Entry{Alias: "alias", Protocol: protocol.Chat, CreatedAt: start.UnixMilli(),
		StatusCode: 200, Usage: protocol.Usage{Total: 5}, UsageKnown: true}
	id, err := svc.Finish(ctx, entry, Lease{KeyID: "client", Period: period}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var createdAt, ledgerPeriod int64
	err = db.QueryRowContext(ctx, `select l.created_at,u.period from request_logs l cross join client_key_quota_usage u
		where l.id=$1 and u.client_key_id='client' and u.tokens=5`, id).Scan(&createdAt, &ledgerPeriod)
	if err != nil || createdAt < now.UnixMilli() || ledgerPeriod != period {
		t.Fatalf("completion time %d, ledger period %d, err %v", createdAt, ledgerPeriod, err)
	}
}
