package health

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func insertHealthChannel(t *testing.T, db *sql.DB) {
	t.Helper()
	_, err := db.Exec(`insert into channels (id,name,base_url,created_at,updated_at)
		values ('channel','Test channel','https://example.invalid',1,1);
		insert into channel_keys (id,channel_id,name,credential_ciphertext,credential_nonce,credential_key_version,created_at,updated_at,state)
		values ('key','channel','Test key','','',1,1,1,'ACTIVE');
		insert into channel_models (channel_id,upstream_model,created_at) values ('channel','model',1);
		insert into channel_key_models (key_id,upstream_model,created_at) values ('key','model',1)`)
	if err != nil {
		t.Fatal(err)
	}
}

func TestReportUsesHalfOpenWindowAndDeduplicatesTrendTraffic(t *testing.T) {
	db := testdb.Open(t)
	insertHealthChannel(t, db)
	ctx := t.Context()
	end := time.Now().UnixMilli()
	start := end - 6*hourMillis
	_, err := db.Exec(`with logs as (
		insert into request_logs (request_id,alias,channel_id,protocol,status_code,total_ms,upstream_attempts,created_at,health_indexed)
		select request_id,'alias','channel','responses',200,100,attempts,at,true
		from (values ('before',1,$1::bigint-1),('retry',6,$1),('single',1,$1+1),('excluded',1,$1+900000),('end',1,$2::bigint)) l(request_id,attempts,at)
		returning id,request_id,created_at
	)
	insert into request_attempts (log_id,attempt_index,channel_id,channel_key_id,upstream_model,outcome,error_code,status_code,elapsed_ms,created_at)
	select id,i,'channel',key_id,model,outcome,error_code,status_code,100,created_at
	from logs join (values
		('before',1,'key','model','FAILURE',null,500),
		('retry',1,'key','model','FAILURE','rate_limit_error',503),
		('retry',2,'key','model','FAILURE',null,403),
		('retry',3,'key','model','FAILURE',null,504),
		('retry',4,'key','model','FAILURE','responses_incomplete',200),
		('retry',5,'key','model','FAILURE','stream_interrupted',200),
		('retry',6,'key','model','FAILURE','other_error',400),
		('single',1,null,null,'SUCCESS',null,200),
		('excluded',1,'key','model','EXCLUDED','responses_incomplete',200),
		('end',1,'key','model','FAILURE',null,500)
	) a(request_id,i,key_id,model,outcome,error_code,status_code) using(request_id)`, start, end)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	channels, err := healthChannels(ctx, tx, "channel", end)
	if err != nil {
		t.Fatal(err)
	}
	result, err := (window{from: start, to: end, channel: "channel", tx: tx}).report(ctx, "6h", 30, channels, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	summary := result["report"].(fields)["channels"].([]fields)[0]
	m := summary["metrics"].(Metrics)
	wantKinds := map[string]int64{"limited": 1, "auth": 1, "timeout": 1, "incomplete": 1, "server": 1, "other": 1}
	if summary["state"] != "CRITICAL" || m.Attempts != 7 || m.OutputLimited != 1 || m.LastObserved == nil || *m.LastObserved != start+1 || !maps.Equal(m.FailureKinds, wantKinds) {
		t.Fatalf("unexpected report summary: %v", summary)
	}
	recent := summary["recent"].(Snapshot)
	if recent.State != "UNKNOWN" || recent.From != end-hourMillis || recent.Metrics.Attempts != 0 {
		t.Fatalf("unexpected one-hour snapshot: %+v", recent)
	}
	trend := result["trend"].([]fields)
	if len(trend) != 24 || trend[0]["from"] != start || trend[23]["to"] != end {
		t.Fatalf("unexpected trend bounds: %d buckets", len(trend))
	}
	if first := trend[0]; first["to"] != start+15*minuteMillis || first["requests"] != int64(2) || *first["failoverRate"].(*float64) != 0.5 {
		t.Fatalf("unexpected first trend bucket: %v", first)
	}
	if next := trend[1]; next["metrics"].(Metrics).Excluded != 1 || next["requests"] != int64(0) || next["failoverRate"].(*float64) != nil {
		t.Fatalf("unexpected excluded-only bucket: %v", next)
	}
	if empty := trend[2]["metrics"].(Metrics); empty.Attempts != 0 || empty.FailureKinds == nil {
		t.Fatalf("unexpected empty bucket: %+v", empty)
	}
	pairs := result["byModelKey"].([]modelKeyHealth)
	if len(pairs) != 2 || pairs[0].Model != "model" || pairs[0].KeyID == nil || *pairs[0].KeyID != "key" || pairs[0].Name != "Test key" || pairs[0].Metrics.Failures != 6 ||
		pairs[1].Model != "未知模型" || pairs[1].KeyID != nil || pairs[1].Name != "未知密钥" {
		t.Fatalf("unexpected model and key breakdown: %+v", pairs)
	}
}

func TestHealthEndpointsAcceptShortWindowsAndSeparatePendingRecentData(t *testing.T) {
	db := testdb.Open(t)
	insertHealthChannel(t, db)
	ctx := t.Context()
	_, err := db.ExecContext(ctx, `insert into request_logs (request_id,alias,channel_id,protocol,status_code,total_ms,created_at)
		values ('pending','alias','channel','responses',200,100,$1)`, time.Now().Add(-30*time.Minute).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	service := New(db, requestlog.New(ctx, db))
	service.Register(mux)
	tests := []struct {
		name          string
		buckets       int
		width         int64
		reportPending bool
	}{
		{"15m", 15, minuteMillis, false},
		{"1h", 12, 5 * minuteMillis, true},
		{"6h", 24, 15 * minuteMillis, true},
		{"7d", 28, 6 * hourMillis, true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := fmt.Sprintf("/admin/api/channels/channel/health?window=%s", test.name)
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, path, nil))
			if response.Code != http.StatusOK {
				t.Fatalf("GET %s = %d: %s", path, response.Code, response.Body)
			}
			var detail struct {
				Report struct {
					From, To int64
					Indexing bool
					Channels []struct {
						Reason string
						Recent Snapshot
					}
				}
				Trend          []struct{ From, To int64 }
				CooldownEvents []cooldownEvent
			}
			if err := json.Unmarshal(response.Body.Bytes(), &detail); err != nil {
				t.Fatal(err)
			}
			if len(detail.Trend) != test.buckets || detail.Trend[0].From != detail.Report.From || detail.Trend[0].To-detail.Trend[0].From != test.width || detail.Trend[test.buckets-1].To != detail.Report.To {
				t.Fatalf("unexpected trend: %+v", detail.Trend)
			}
			if detail.Report.Indexing != test.reportPending || len(detail.Report.Channels) != 1 {
				t.Fatalf("unexpected report metadata: %+v", detail.Report)
			}
			state := detail.Report.Channels[0]
			if state.Recent.Reason != "历史数据补齐中" || (state.Reason == "历史数据补齐中") != test.reportPending {
				t.Fatalf("unexpected pending state: %+v", state)
			}
		})
	}
	recent, err := service.Recent(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if got := recent["channel"]; got.Reason != "历史数据补齐中" || got.To-got.From != hourMillis {
		t.Fatalf("unexpected notification snapshot: %+v", got)
	}
}

func TestCompactOverviewRefreshesCooldownsWithoutRequeryingHistory(t *testing.T) {
	db := testdb.Open(t)
	insertHealthChannel(t, db)
	ctx := t.Context()
	router := routing.New(db)
	service := New(db, requestlog.New(ctx, db))
	service.SetRouting(router)
	mux := http.NewServeMux()
	service.Register(mux)
	type summary struct {
		CoolingCandidates int
		Metrics           Metrics
		Requests          requestStats
	}
	read := func(query string) summary {
		t.Helper()
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "/admin/api/channel-health?window=24h"+query, nil))
		var result struct{ Channels []summary }
		if err := json.Unmarshal(response.Body.Bytes(), &result); err != nil || len(result.Channels) != 1 {
			t.Fatalf("unexpected health response: %s", response.Body)
		}
		return result.Channels[0]
	}
	if got := read("&compact=true"); got.CoolingCandidates != 0 || got.Metrics.Attempts != 0 {
		t.Fatalf("initial overview: %+v", got)
	}
	_, err := db.ExecContext(ctx, `with log as (
		insert into request_logs (request_id,alias,channel_id,protocol,status_code,total_ms,upstream_attempts,created_at,health_indexed)
		values ('new','alias','channel','responses',200,100,1,$1,true) returning id, created_at)
		insert into request_attempts (log_id,attempt_index,channel_id,outcome,status_code,elapsed_ms,created_at)
		select id,1,'channel','SUCCESS',200,100,created_at from log`, time.Now().Add(-time.Minute).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	candidate := routing.Candidate{Channel: &channel.Channel{ID: "channel"}, Key: &channel.Key{ID: "key"}, Upstream: "model"}
	permit := router.AcquireCooldown(candidate, false)
	defer permit.Release()
	permit.Finish(requestlog.Attempt{StatusCode: 429, ErrorCode: "upstream_error", Retryable: true}, 0)
	if got := read("&compact=true"); got.CoolingCandidates != 1 || got.Metrics.Attempts != 0 {
		t.Fatalf("cached history and current cooldown: %+v", got)
	}
	if got := read("&compact=true&refresh=true"); got.Metrics.Attempts != 1 || got.Metrics.P95Total != nil || got.Requests.Requests != 0 {
		t.Fatalf("refreshed compact overview: %+v", got)
	}
	if got := read(""); got.Metrics.P95Total == nil || got.Requests.Requests != 1 {
		t.Fatalf("full overview: %+v", got)
	}
}

func TestCooldownChangesReachChannelHealthDetail(t *testing.T) {
	db := testdb.Open(t)
	insertHealthChannel(t, db)
	ctx := t.Context()
	router := routing.New(db)
	candidate := routing.Candidate{Channel: &channel.Channel{ID: "channel"}, Key: &channel.Key{ID: "key"}, Upstream: "provider:model"}
	verifyFailure := func(c routing.Candidate, status int, want string) {
		t.Helper()
		permit := router.AcquireCooldown(c, true)
		defer permit.Release()
		if reason := permit.Finish(requestlog.Attempt{StatusCode: status, ErrorCode: "upstream_error", Retryable: true}, 0); reason != want {
			t.Fatalf("recording %d: reason=%q, want %q", status, reason, want)
		}
	}
	stale := router.AcquireCooldown(candidate, false)
	defer stale.Release()
	verifyFailure(candidate, 429, "rate_limited")
	stale.Finish(requestlog.Attempt{StatusCode: 200}, 0)
	if changes := router.CooldownEvents("channel", 0, time.Now().UnixMilli()+1); len(changes) != 1 || changes[0].Cleared {
		t.Fatalf("late success cleared a newer cooldown: %+v", changes)
	}
	verifyFailure(candidate, 401, "auth_failure")
	if err := router.ClearCooldown(ctx, "channel", "key", ""); err != nil {
		t.Fatal(err)
	}
	if err := router.ClearCooldown(ctx, "channel", "key", ""); err != nil {
		t.Fatal(err)
	}
	verifyFailure(candidate, 502, "transient")
	recovered := router.AcquireCooldown(candidate, true)
	defer recovered.Release()
	recovered.Finish(requestlog.Attempt{StatusCode: 200}, 0)
	otherCandidate := candidate
	otherCandidate.Channel = &channel.Channel{ID: "other-channel"}
	verifyFailure(otherCandidate, 502, "transient")

	tx, err := db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	end := time.Now().UnixMilli() + 1
	p := window{from: end - 15*minuteMillis, to: end, channel: "channel", tx: tx, cooldownHistory: router.CooldownEvents}
	channels, err := healthChannels(ctx, tx, "channel", end)
	if err != nil {
		t.Fatal(err)
	}
	result, err := p.report(ctx, "15m", 30, channels, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	got := result["cooldownEvents"].([]cooldownEvent)
	want := map[cooldownEvent]int{
		{Scope: "channel", Cleared: true}:                                                          1,
		{Scope: "channel", Reason: "transient"}:                                                    1,
		{Scope: "candidate", Cleared: true, KeyName: "Test key", Model: "provider:model"}:          1,
		{Scope: "key", Cleared: true, KeyName: "Test key"}:                                         1,
		{Scope: "key", KeyName: "Test key", Reason: "auth_failure"}:                                1,
		{Scope: "candidate", KeyName: "Test key", Model: "provider:model", Reason: "rate_limited"}: 1,
	}
	counts := make(map[cooldownEvent]int)
	for _, event := range got {
		event.At = 0
		counts[event]++
	}
	if !maps.Equal(counts, want) {
		t.Fatalf("unexpected health cooldown history: %+v", got)
	}
}
