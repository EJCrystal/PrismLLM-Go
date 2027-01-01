package usage

import (
	"encoding/json"
	"testing"

	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestReplayLegacyReceiptsAndPriceSnapshot(t *testing.T) {
	db := testdb.Open(t)
	ctx := t.Context()
	logged := 0
	s := New(db, nil, nil, func() { logged++ })
	for _, query := range []string{
		`insert into client_keys(id,name,key_hash,key_prefix,created_at) values ('client','Client','hash','test',1)`,
		`insert into channels(id,name,base_url,created_at,updated_at) values ('channel','Channel','https://example.invalid',1,1)`,
		`insert into channel_keys(id,channel_id,name,credential_ciphertext,credential_nonce,credential_key_version,created_at,updated_at,state)
		 values ('key','channel','Key','','',1,1,1,'ACTIVE')`,
		`insert into durable_quota_receipts(event_id,created_at) values ('already-settled',1)`,
		`alter table client_key_quota_usage add constraint fail_client_charge check(tokens <> 10)`,
	} {
		if _, err := db.ExecContext(ctx, query); err != nil {
			t.Fatal(err)
		}
	}
	request := json.RawMessage(`{
		"kind":"request","id":"outer","quotaReceiptId":"client-receipt","logReceiptId":"log-receipt",
		"clientKeyId":"client","period":12,"quotaRevision":2,"tokens":10,"usdCost":"0.10000001",
		"channelQuotaCharges":[
			{"channelId":"channel","channelKeyId":"key","period":11,"resetRevision":3,"receiptId":"already-settled","tokens":3,"usdCost":"0.02"},
			{"channelId":"channel","channelKeyId":"key","period":11,"resetRevision":3,"receiptId":"key-receipt","tokens":7,"usdCost":"0.08000001"}
		],
		"requestLog":{
			"requestId":"request","alias":"model","protocol":"responses","statusCode":200,"totalMs":120,
			"usageKnown":true,"inputTokens":0,"outputTokens":10,"costAmount":"0.10000001","costCurrency":"USD",
			"pricingMode":"volume","inputPricePerMillion":"0.12345678","priceTiersJson":"[{\"upToTokens\":null,\"inputPricePerMillion\":\"0.12345678\",\"outputPricePerMillion\":\"0.2\"}]",
			"createdAt":12345,"stream":true,"firstTokenMs":0,"upstreamAttempts":1,
			"attemptsJson":"[{\"index\":0,\"skipped\":true},{\"index\":1,\"channelId\":\"channel\",\"statusCode\":200,\"billing\":{\"outputTokens\":10,\"costUsd\":\"0.10000001\"}}]",
			"requestBody":"prefix","requestBodySizeBytes":120,"requestBodySizeExact":false,"requestBodyTruncated":true
		}
	}`)
	if err := s.ReplayLegacy(ctx, request); err == nil || logged != 1 {
		t.Fatalf("expected independent log success during quota failure: logs=%d, err=%v", logged, err)
	}
	if _, err := db.ExecContext(ctx, "alter table client_key_quota_usage drop constraint fail_client_charge"); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := s.ReplayLegacy(ctx, request); err != nil {
			t.Fatal(err)
		}
	}
	if logged != 1 {
		t.Fatalf("log callback fired %d times", logged)
	}
	old := json.RawMessage(`{
		"kind":"request","logReceiptId":"log-receipt","channelQuotaChannelId":"channel","channelQuotaKeyId":"key",
		"channelQuotaReceiptId":"single-receipt","channelQuotaPeriod":10,"tokens":4,"usdCost":"0.03",
		"requestLog":{"requestId":"request","alias":"model","protocol":"responses","statusCode":200,"createdAt":12345,
			"pricingMode":"token","priceTiersJson":"[]","attemptsJson":"[]"}
	}`)
	for range 2 {
		if err := s.ReplayLegacy(ctx, old); err != nil {
			t.Fatal(err)
		}
	}
	for _, query := range []string{
		`select count(*) from client_key_quota_usage where client_key_id='client' and period=12 and reset_revision=2 and tokens=10 and usd_cost=0.10000001`,
		`select count(*) from channel_key_daily_usage where channel_key_id='key' and period=11 and reset_revision=3 and tokens=7 and usd_cost=0.08000001`,
		`select count(*) from channel_key_daily_usage where channel_key_id='key' and period=10 and reset_revision=0 and tokens=4 and usd_cost=0.03`,
		`select count(*) from durable_request_log_receipts where event_id='log-receipt'`,
		`select count(*) from request_logs l join request_log_bodies b on b.log_id=l.id
		 where request_id='request' and created_at=12345 and stream and first_token_ms=0 and upstream_attempts=1
		 and input_tokens=0 and output_tokens=10 and total_tokens is null and cached_tokens is null
		 and cost_amount=0.10000001 and pricing_mode='volume' and input_price_per_million=0.12345678
		 and price_tiers_json::jsonb->0->>'outputPricePerMillion'='0.2' and attempts_json::jsonb->1->'billing'->>'costUsd'='0.10000001'
		 and request_body_size_bytes=120 and not request_body_size_exact and request_body_truncated and body_gzip is not null`,
		`select count(*) from request_attempts where attempt_index=1 and stream and output_tokens=10 and created_at=12345`,
	} {
		var count int
		if err := db.QueryRowContext(ctx, query).Scan(&count); err != nil || count != 1 {
			t.Fatalf("expected one row, got %d, err %v for %s", count, err, query)
		}
	}
}
