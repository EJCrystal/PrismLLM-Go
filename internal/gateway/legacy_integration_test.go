package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

// TestLegacyJVMEnvelopesReplayAcrossPartialFailure uses JCA-generated fixtures
// to verify compatibility independently of Go's encryption implementation.
func TestLegacyJVMEnvelopesReplayAcrossPartialFailure(t *testing.T) {
	db := testdb.Open(t)
	dir := t.TempDir()
	t.Setenv("DURABLE_WRITE_DIRECTORY", dir)
	t.Setenv("QUOTA_PLUGIN_DIR", t.TempDir())
	t.Setenv("IQ_JUDGE_PLUGIN_DIR", t.TempDir())
	start := func() *Server {
		t.Helper()
		s, err := newServer(t.Context(), db, bytes.Repeat([]byte{7}, 32))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.transport.CloseIdleConnections)
		return s
	}
	s := start()
	for _, query := range []string{
		`insert into client_keys(id,name,key_hash,key_prefix,created_at) values ('client','Client','hash','test',1)`,
		`insert into channels(id,name,base_url,created_at,updated_at) values ('channel','Channel','https://example.invalid',1,1)`,
		`insert into channel_keys(id,channel_id,name,credential_ciphertext,credential_nonce,credential_key_version,created_at,updated_at,state) values ('key','channel','Key','','',1,1,1,'ACTIVE')`,
		`update channels set key_disable_policy=json_build_object('enabled',true,'rules',json_build_array(json_build_object('id','credential_failed','name','Authentication failure','statusCodes',json_build_array(401),'threshold',2,'action','PERMANENT')))::text where id='channel'`,
		`alter table client_key_quota_usage add constraint block_legacy_charge check(tokens <> 12)`,
	} {
		if _, err := db.ExecContext(t.Context(), query); err != nil {
			t.Fatal(err)
		}
	}
	fixtures, err := filepath.Glob(filepath.Join("testdata", "legacy-compensation", "*.event"))
	if err != nil || len(fixtures) != 3 {
		t.Fatalf("expected three JVM fixtures: %v, %v", fixtures, err)
	}
	copyFixtures := func() {
		t.Helper()
		for _, path := range fixtures {
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, filepath.Base(path)), raw, 0600); err != nil {
				t.Fatal(err)
			}
		}
	}
	copyFixtures()
	notes := filepath.Join(dir, "operator-notes.txt")
	if err := os.WriteFile(notes, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	assertRows := func(want int, query string) {
		t.Helper()
		var count int
		if err := db.QueryRowContext(t.Context(), query).Scan(&count); err != nil || count != want {
			t.Fatalf("expected %d rows, got %d: %v; %s", want, count, err, query)
		}
	}
	if err := s.replayLegacy(t.Context(), dir); err == nil {
		t.Fatal("a rejected quota write was acknowledged")
	} else {
		t.Logf("partial replay remained pending: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, filepath.Base(fixtures[0]))); err != nil {
		t.Fatalf("partially applied event was removed: %v", err)
	}
	assertRows(1, `select count(*) from request_logs where request_id='legacy-jvm-request'`)
	assertRows(1, `select count(*) from durable_request_log_receipts where event_id='jvm-request-log'`)
	assertRows(0, `select count(*) from durable_quota_receipts where event_id='jvm-client-quota'`)
	if _, err := db.ExecContext(t.Context(), "alter table client_key_quota_usage drop constraint block_legacy_charge"); err != nil {
		t.Fatal(err)
	}
	if err := start().replayLegacy(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	// Simulate a crash after commit and before deleting acknowledged files.
	copyFixtures()
	if err := start().replayLegacy(t.Context(), dir); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`select count(*) from request_logs where request_id='legacy-jvm-request' and created_at=4242 and stream and first_token_ms=0 and input_tokens=2 and output_tokens=10 and total_tokens=12 and cost_amount=0.12500001 and input_price_per_million=0.12345678 and request_body_size_bytes=120 and not request_body_size_exact and request_body_truncated`,
		`select count(*) from request_attempts where attempt_index=1 and output_tokens=10 and output_tokens_per_attempt and created_at=4242`,
		`select count(*) from client_key_quota_usage where client_key_id='client' and period=42 and reset_revision=2 and tokens=12 and usd_cost=0.12500001`,
		`select count(*) from channel_key_daily_usage where channel_key_id='key' and period=41 and reset_revision=3 and tokens=12 and usd_cost=0.12500001`,
		`select count(*) from durable_quota_receipts where event_id='jvm-client-quota'`,
		`select count(*) from durable_quota_receipts where event_id='jvm-channel-quota'`,
		`select count(*) from admin_audit_logs where request_id='legacy-jvm-audit' and created_at=4243 and actor='legacy operator' and action='settings.update' and details::jsonb=json_build_object('enabled',false)::jsonb`,
		`select count(*) from durable_admin_audit_receipts where event_id='22222222-2222-4222-8222-222222222222'`,
		`select count(*) from durable_key_outcome_receipts where event_id='jvm-key-outcome'`,
		`select count(*) from channel_key_health where key_id='key' and jsonb_array_length(rule_counters::jsonb#>'{counters,credential_failed,timestamps}')=1 and rule_counters::jsonb#>>'{counters,credential_failed,timestamps,0}'='4244'`,
	} {
		assertRows(1, query)
	}
	for _, path := range fixtures {
		if _, err := os.Stat(filepath.Join(dir, filepath.Base(path))); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("acknowledged fixture remains: %s, %v", path, err)
		}
	}
	if _, err := os.Stat(notes); err != nil {
		t.Fatalf("replay removed an unrelated file: %v", err)
	}
}

// TestLegacyInvalidEnvelopesRemainForRecovery checks that unsupported formats,
// mismatched identities and unreadable envelopes are never acknowledged.
func TestLegacyInvalidEnvelopesRemainForRecovery(t *testing.T) {
	vault, err := credential.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	const id = "11111111-1111-4111-8111-111111111111"
	for _, name := range []string{"unsupported version", "payload identity", "unknown kind", "unreadable envelope", "filename identity"} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			payload := fields{"id": id, "kind": "request"}
			if name == "unknown kind" {
				payload["kind"] = "future"
			}
			if name == "payload identity" {
				payload["id"] = "other"
			}
			rawPayload, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			ciphertext, nonce, err := vault.Seal(string(rawPayload), id)
			if err != nil {
				t.Fatal(err)
			}
			envelope := fields{"id": id, "nonce": nonce, "ciphertext": ciphertext, "version": 1}
			switch name {
			case "unsupported version":
				envelope["version"] = 3
			case "unreadable envelope":
				envelope["ciphertext"] = "invalid"
			case "filename identity":
				envelope["id"] = "other"
			}
			raw, err := json.Marshal(envelope)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, "00000000000000000001-"+id+".event")
			if err := os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			replayErr := (&Server{vault: vault}).replayLegacy(t.Context(), dir)
			if replayErr == nil {
				t.Fatal("invalid event did not stop replay")
			}
			message := map[string]string{
				"unsupported version": "unsupported compensation format",
				"filename identity":   "mismatched filename",
				"payload identity":    "invalid compensation payload",
				"unknown kind":        "unknown compensation event kind",
			}[name]
			if message != "" && !strings.Contains(replayErr.Error(), message) {
				t.Fatalf("event failed for an unrelated reason: %v", replayErr)
			}
			if _, err := os.Stat(path); err != nil {
				t.Fatalf("invalid event was removed: %v", err)
			}
		})
	}
	t.Run("cancelled startup", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "00000000000000000001-"+id+".event")
		if err := os.WriteFile(path, []byte("{}"), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		if err := (&Server{vault: vault}).replayLegacy(ctx, dir); !errors.Is(err, context.Canceled) {
			t.Fatalf("startup cancellation was ignored: %v", err)
		}
		if _, err := os.Stat(path); err != nil {
			t.Fatalf("cancelled replay removed an event: %v", err)
		}
	})
}
