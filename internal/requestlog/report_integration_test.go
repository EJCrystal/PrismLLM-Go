package requestlog

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestReportCostsAndLogDrillDown(t *testing.T) {
	db := testdb.Open(t)
	_, err := db.Exec(`insert into request_logs
        (request_id, trace_id, client_key_id, alias, channel_id, upstream_model, protocol, status_code, total_ms,
         input_tokens, output_tokens, total_tokens, usage_known, cost_amount, partial_cost, upstream_attempts,
         error_code, upstream_error_code, created_at)
        values ('recovered','trace-1','caller','alias','final','model','responses',200,50,10,5,null,true,0.01,false,2,null,null,1000),
               ('partial',null,'caller','alias','final','model','responses',200,100,9,4,null,true,0.02,true,1,null,'server_error',1001),
               ('unpriced',null,null,'alias','second','model','responses',503,250,3,2,5,true,null,false,1,' offline ',null,1002),
               ('unknown',null,null,'alias','second','model','responses',502,150,null,null,null,false,null,false,1,null,null,1003),
               ('local',null,null,'alias',null,null,'responses',403,2,null,null,null,false,null,false,0,null,null,1004);
        insert into request_attempts (log_id,attempt_index,channel_id,channel_key_id,upstream_model,outcome,error_code,status_code,elapsed_ms,created_at)
        select id,1,'first','first-key','other-model','FAILURE','limited',429,20,1000 from request_logs where request_id='recovered'
        union all
        select id,2,'final','final-key','model','SUCCESS',null,200,30,1000 from request_logs where request_id='recovered'`)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	New(context.Background(), db).Register(mux)
	get := func(path string, status int, out any) {
		t.Helper()
		recorder := httptest.NewRecorder()
		mux.ServeHTTP(recorder, httptest.NewRequest(http.MethodGet, "/admin/api/"+path, nil))
		if recorder.Code != status {
			t.Fatalf("%s: got %d, want %d: %s", path, recorder.Code, status, recorder.Body.String())
		}
		if out != nil {
			if err := json.Unmarshal(recorder.Body.Bytes(), out); err != nil {
				t.Fatal(err)
			}
		}
	}
	type totals struct {
		Requests, Errors, TotalTokens, PricedRequests, UnpricedRequests, UnknownUsageRequests, SuccessfulLatencySamples int
		CostUSD                                                                                                         string
	}
	var report struct {
		Total       totals
		ByErrorCode []struct {
			ID                   string
			TotalTokens          int
			CostUSD              *string
			CostCoverageComplete bool
		}
		Trend []struct {
			CostUSD              *string
			MissingCosts         int
			CostCoverageComplete bool
		}
	}
	get("usage-report?from=1000&to=1004", 200, &report)
	want := totals{Requests: 5, Errors: 4, TotalTokens: 33, PricedRequests: 1, UnpricedRequests: 2, UnknownUsageRequests: 1, SuccessfulLatencySamples: 1, CostUSD: "0.03"}
	if report.Total != want {
		t.Fatalf("totals = %+v, want %+v", report.Total, want)
	}
	if len(report.Trend) != 1 || report.Trend[0].CostUSD == nil || *report.Trend[0].CostUSD != "0.03" ||
		report.Trend[0].MissingCosts != 3 || report.Trend[0].CostCoverageComplete {
		t.Fatalf("unexpected trend: %+v", report.Trend)
	}
	if len(report.ByErrorCode) != 4 || report.ByErrorCode[3].ID != "unknown_error" || report.ByErrorCode[3].TotalTokens != 13 ||
		report.ByErrorCode[3].CostUSD == nil || *report.ByErrorCode[3].CostUSD != "0.02" || report.ByErrorCode[3].CostCoverageComplete {
		t.Fatalf("unexpected errors: %+v", report.ByErrorCode)
	}
	get("usage-report?from=1000&to=1004&summaryOnly=true", 200, &report)
	want.SuccessfulLatencySamples = 0
	if report.Total != want || len(report.Trend) != 0 || len(report.ByErrorCode) != 0 {
		t.Fatalf("unexpected summary: %+v", report)
	}
	get("usage-report?summaryOnly=", 400, nil)

	var logs []struct{ RequestID, Outcome string }
	get("request-logs?failedAttemptChannel=first&attemptError=limited&attemptKeyId=first-key&attemptModel=other-model&clientKeyId=caller&traceId=trace-1&requestId=recovered&upstreamModel=model&protocol=responses", 200, &logs)
	if len(logs) != 1 || logs[0].RequestID != "recovered" || logs[0].Outcome != "recovered" {
		t.Fatalf("failed attempt drill-down: %+v", logs)
	}
	get("request-logs?failedAttemptChannel=first&attemptKeyId=final-key", 200, &logs)
	if len(logs) != 0 {
		t.Fatalf("attempt filters matched separate attempts: %+v", logs)
	}
	get("request-logs?errorCode=unknown_error", 200, &logs)
	if len(logs) != 1 || logs[0].RequestID != "partial" || logs[0].Outcome != "failed" {
		t.Fatalf("error group drill-down: %+v", logs)
	}
	get("request-logs?attemptError=limited", 400, nil)
}

func TestUsageReportAverageLatency(t *testing.T) {
	db := testdb.Open(t)
	_, err := db.ExecContext(t.Context(), `insert into request_logs
        (request_id, alias, protocol, status_code, first_token_ms, total_ms, created_at)
        select 'latency-' || sample, 'alias', 'responses', 200,
            case when sample=1 then 99 else 100 end, case when sample=1 then 100 else 101 end, 1000
        from generate_series(1, 200) as sample`)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	New(t.Context(), db).Register(mux)
	type averages struct{ AvgFirstTokenMs, AvgTotalMs int64 }
	for _, mode := range []string{"false", "true"} {
		t.Run("summaryOnly="+mode, func(t *testing.T) {
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin/api/usage-report?from=1000&to=1000&summaryOnly="+mode, nil))
			if w.Code != http.StatusOK {
				t.Fatalf("got %d: %s", w.Code, w.Body.String())
			}
			var report struct {
				Total      averages
				ByProtocol []averages
			}
			if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			// The total rounds 99.995 and 100.995 before truncating.
			if want := (averages{AvgFirstTokenMs: 100, AvgTotalMs: 101}); report.Total != want {
				t.Fatalf("total = %+v, want %+v", report.Total, want)
			}
			if mode == "false" {
				want := averages{AvgFirstTokenMs: 99, AvgTotalMs: 100}
				if len(report.ByProtocol) != 1 || report.ByProtocol[0] != want {
					t.Fatalf("protocols = %+v, want one group with %+v", report.ByProtocol, want)
				}
			}
		})
	}
}

func TestUsageReportQueryParameterBounds(t *testing.T) {
	db := testdb.Open(t)
	_, err := db.ExecContext(t.Context(),
		"insert into request_logs (request_id,alias,protocol,status_code,total_ms,created_at) values ('range-probe','alias','responses',200,10,1234567), ('offset-probe','alias','responses',200,10,-1)")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	New(t.Context(), db).Register(mux)
	for _, test := range []struct {
		name, query, wantError string
		from, to, bucket       int64
		defaultTo, wantBucket  bool
	}{
		{name: "malformed from uses prior week", query: "from=bad&to=1234567", from: 1234567 - 7*dayMillis, to: 1234567},
		{name: "malformed to uses now", query: "from=bad&to=bad", defaultTo: true},
		{name: "negative dates and surrounding spaces", query: "from=+-24+&to=-23", from: -24, to: -23},
		{name: "zero width and default offset", query: "from=1234567&to=1234567&timezoneOffsetMinutes=bad", from: 1234567, to: 1234567, wantBucket: true},
		{name: "spaced offset uses default", query: "from=0&to=1234567&timezoneOffsetMinutes=+841+", to: 1234567, wantBucket: true},
		{name: "int32 overflow uses default", query: "from=0&to=1234567&timezoneOffsetMinutes=2147483648", to: 1234567, wantBucket: true},
		{name: "upper offset is clamped", query: "from=-1&to=0&timezoneOffsetMinutes=841", from: -1, bucket: -3_600_000, wantBucket: true},
		{name: "lower offset is clamped", query: "from=0&to=1234567&timezoneOffsetMinutes=-841", to: 1234567, bucket: 3_600_000, wantBucket: true},
		{name: "exact 30 days", query: "from=0&to=2592000000", to: 30 * dayMillis},
		{name: "too long", query: "from=0&to=2592000001", wantError: "报表时间范围不能超过 30 天"},
		{name: "reversed", query: "from=1&to=0", wantError: "报表开始时间不能晚于结束时间"},
		{name: "range exceeds int64", query: "from=-9223372036854775808&to=9223372036854775807", wantError: "报表时间范围不能超过 30 天"},
	} {
		t.Run(test.name, func(t *testing.T) {
			before := time.Now().UnixMilli()
			w := httptest.NewRecorder()
			mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/admin/api/usage-report?"+test.query, nil))
			if test.wantError != "" {
				if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "invalid_report_range") || !strings.Contains(w.Body.String(), test.wantError) {
					t.Fatalf("got %d %s, want invalid_report_range %s", w.Code, w.Body.String(), test.wantError)
				}
				return
			}
			if w.Code != http.StatusOK {
				t.Fatalf("got %d %s", w.Code, w.Body.String())
			}
			var report struct {
				From, To int64
				Trend    []struct{ BucketStart int64 }
			}
			if err := json.Unmarshal(w.Body.Bytes(), &report); err != nil {
				t.Fatal(err)
			}
			if test.defaultTo {
				if report.To < before || report.To > time.Now().UnixMilli() || report.From != report.To-7*dayMillis {
					t.Fatalf("incorrect fallback dates: %+v", report)
				}
			} else if report.From != test.from || report.To != test.to {
				t.Fatalf("range = [%d, %d], want [%d, %d]", report.From, report.To, test.from, test.to)
			}
			if test.wantBucket && (len(report.Trend) != 1 || report.Trend[0].BucketStart != test.bucket) {
				t.Fatalf("trend = %+v, want one bucket at %d", report.Trend, test.bucket)
			}
		})
	}
}
