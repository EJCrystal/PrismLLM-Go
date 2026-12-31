package gateway

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func TestChannelHealthShowsCurrentAdmissionForAuthorizedModels(t *testing.T) {
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	s, g := testAdminHandlers(t)
	s.db.SetMaxOpenConns(1)
	ctx := t.Context()
	channelID := g.testChannel("https://channel.invalid")
	var keyID string
	if err := s.db.QueryRowContext(ctx, "select id from channel_keys where channel_id=$1", channelID).Scan(&keyID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "insert into channel_models (channel_id,upstream_model,created_at,catalog_active) values ($1,'inactive-model',0,false)", channelID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "insert into channel_key_models (key_id,upstream_model,created_at) values ($1,'inactive-model',0)", keyID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(ctx, "insert into channel_key_rate_limits (key_id,enabled,daily_request_limit,updated_at) values ($1,true,0,0)", keyID); err != nil {
		t.Fatal(err)
	}

	check := func(wantState, wantReason string, wantScope *string) {
		t.Helper()
		var detail struct {
			Availability []struct {
				KeyID, Model, State, Reason string
				CooldownScope               *string
			}
			Report struct {
				Channels []struct{ TotalCandidates int }
			}
		}
		if err := json.Unmarshal(g.call(http.MethodGet, "/admin/api/channels/"+channelID+"/health?window=15m", nil, 200), &detail); err != nil {
			t.Fatal(err)
		}
		if len(detail.Availability) != 1 || len(detail.Report.Channels) != 1 || detail.Report.Channels[0].TotalCandidates != 1 {
			t.Fatalf("inactive model counted as a candidate: %+v", detail)
		}
		got := detail.Availability[0]
		if got.KeyID != keyID || got.Model != "test-model" || got.State != wantState || got.Reason != wantReason {
			t.Fatalf("availability = %+v, want %s (%s)", got, wantState, wantReason)
		}
		if (got.CooldownScope == nil) != (wantScope == nil) || wantScope != nil && *got.CooldownScope != *wantScope {
			t.Fatalf("availability = %+v, unexpected cooldown scope", got)
		}
	}
	check("BLOCKED", "今日请求数已满", nil)

	routes, err := s.routing.Catalog(ctx)
	if err != nil {
		t.Fatal(err)
	}
	candidate := routes["test-model"].Pool[0]
	setCooldown := func(until time.Time) {
		t.Helper()
		if _, err := s.db.ExecContext(ctx, `insert into cooldown_state (state_key,consecutive_failures,cooldown_until,updated_at,reason)
			values ($1,1,$2,0,'rate_limited') on conflict (state_key) do update set cooldown_until=excluded.cooldown_until`,
			"kc:"+channelID+":"+keyID+":test-model", until.UnixMilli()); err != nil {
			t.Fatal(err)
		}
		if err := s.routing.RestoreCooldowns(ctx); err != nil {
			t.Fatal(err)
		}
	}
	setCooldown(time.Now().Add(time.Minute))
	scope := "candidate"
	check("COOLDOWN", "rate_limited", &scope)

	setCooldown(time.Now().Add(-time.Minute))
	permit := s.routing.AcquireCooldown(candidate, false)
	if permit == nil {
		t.Fatal("could not claim the expired cooldown")
	}
	defer permit.Release()
	check("PROBING", "等待探测请求完成", nil)
}
