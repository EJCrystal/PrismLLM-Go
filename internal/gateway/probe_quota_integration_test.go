package gateway

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
)

func TestProbeAdmissionPrecedesDailyQuota(t *testing.T) {
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	s, g := testAdminHandlers(t)
	ctx := t.Context()
	channelID := g.testChannel("https://example.test/v1")
	var keyID string
	if err := s.db.QueryRowContext(ctx, "select id from channel_keys where channel_id=$1", channelID).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "update channel_keys set state='AUTO_TEMPORARY',auto_disable_until=$2 where id=$1", keyID, time.Now().Add(-time.Minute).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "insert into channel_key_rate_limits(key_id,enabled,daily_request_limit,updated_at) values($1,true,1,0)", keyID); err != nil {
		t.Fatal(err)
	}
	routes, err := s.routing.Catalog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	candidate := routes["test-model"].Pool[0]
	candidate.Target = protocol.Chat
	request := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", nil)
	turn := s.newTurn(httptest.NewRecorder(), request, protocol.Chat, nil)
	turn.log.Alias = "test-model"
	turn.log.Body = []byte(`{"model":"test-model","messages":[{"role":"user","content":"hi"}]}`)

	// A concurrent request claims the probe after this attempt reads its route.
	first := *candidate.Key
	if ok, err := s.keyPolicy.LeaseProbe(ctx, channelID, &first); err != nil || !ok {
		t.Fatalf("claim concurrent probe: %v (%v)", ok, err)
	}
	var attempt requestlog.Attempt
	if failure := turn.attempt(ctx, candidate, &attempt, s.routing.AcquireCooldown(candidate, false), false); failure == nil || attempt.SkipReason != "key_probe_busy" {
		t.Fatalf("contended probe: %+v, attempt %+v", failure, attempt)
	}
	var requests int64
	if err := s.db.QueryRowContext(ctx, "select coalesce(sum(requests),0) from channel_key_daily_usage where channel_key_id=$1", keyID).Scan(&requests); err != nil || requests != 0 {
		t.Fatalf("contended probe consumed %d daily requests (%v)", requests, err)
	}
	if err := s.keyPolicy.ReleaseProbe(ctx, channelID, first); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "update channel_key_rate_limits set daily_request_limit=0 where key_id=$1", keyID); err != nil {
		t.Fatal(err)
	}
	routes, err = s.routing.Catalog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	candidate = routes["test-model"].Pool[0]
	candidate.Target = protocol.Chat
	attempt = requestlog.Attempt{}
	if failure := turn.attempt(ctx, candidate, &attempt, s.routing.AcquireCooldown(candidate, false), false); failure == nil || attempt.SkipReason != "key_rate_limit_daily_requests" {
		t.Fatalf("quota denial after claim: %+v, attempt %+v", failure, attempt)
	}
	var until *int64
	var version int64
	if err := s.db.QueryRowContext(ctx, "select probe_until,state_version from channel_keys where id=$1", keyID).Scan(&until, &version); err != nil || until != nil || version != first.StateVersion+1 {
		t.Fatalf("quota denial retained probe %v at version %d (%v)", until, version, err)
	}
}
