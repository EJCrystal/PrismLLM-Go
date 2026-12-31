package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

type fixedActivity struct {
	now        time.Time
	calls      [][]string
	activities map[string]KeyActivity
}

func (a *fixedActivity) ClientActivity(ids []string) (time.Time, map[string]KeyActivity) {
	a.calls = append(a.calls, slices.Clone(ids))
	return a.now, a.activities
}

func TestClientKeyListSamplesUsageOnce(t *testing.T) {
	t.Setenv("DATABASE_POOL_SIZE", "1")
	db := testdb.Open(t)
	now := time.Date(2026, 2, 8, 0, 0, 1, 0, time.UTC)
	start := now.Truncate(24 * time.Hour)
	activity := &fixedActivity{now: now, activities: map[string]KeyActivity{
		"a": {ConcurrentRequests: 2, CurrentMinuteRequests: 4},
		"b": {ConcurrentRequests: 1, CurrentMinuteRequests: 3},
		"c": {CurrentMinuteRequests: 5},
	}}
	_, err := db.ExecContext(t.Context(), "INSERT INTO client_keys(id,name,key_hash,key_prefix,created_at,daily_request_limit) VALUES("+
		"'a','a','hash-a','prefix-a',$1,10),('b','b','hash-b','prefix-b',$2,10),('c','c','hash-c','prefix-c',$1,null)",
		start.Add(-time.Hour).UnixMilli(), start.Add(time.Millisecond).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	_, err = db.ExecContext(t.Context(), "INSERT INTO client_key_quota_usage(client_key_id,period,requests) VALUES "+
		"('a',$1,6),('b',$1,7),('c',$1,8),('a',$1-1,19)", start.Unix()/86400)
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	New(db, activity).Register(mux)
	request := func(method, route, body string) []byte {
		t.Helper()
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(method, "/admin/api/client-keys"+route, strings.NewReader(body)))
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s returned %d: %s", method, route, w.Code, w.Body.String())
		}
		return w.Body.Bytes()
	}
	var keys []Key
	if err := json.Unmarshal(request(http.MethodGet, "", ""), &keys); err != nil {
		t.Fatal(err)
	}
	if len(keys) != 3 || len(activity.calls) != 1 || !slices.Equal(activity.calls[0], []string{"b", "a", "c"}) {
		t.Fatalf("keys = %d, activity calls = %v", len(keys), activity.calls)
	}
	for _, key := range keys {
		got := key.QuotaUsage
		counters := activity.activities[key.ID]
		wantDaily := map[string]int64{"a": 6, "b": 7, "c": 8}[key.ID]
		if got.CurrentMinuteRequests != counters.CurrentMinuteRequests || got.ConcurrentRequests != counters.ConcurrentRequests || got.DailyRequests != wantDaily {
			t.Fatalf("%s usage = %+v, want daily %d and %+v", key.ID, got, wantDaily, counters)
		}
		if key.DailyRequestLimit == nil {
			if got.SampledAt != nil || got.PeriodStart != nil || got.NextResetAt != nil {
				t.Fatalf("unexpected period for unlimited key %s: %+v", key.ID, got)
			}
			continue
		}
		if got.SampledAt == nil || *got.SampledAt != now.UnixMilli() ||
			got.PeriodStart == nil || *got.PeriodStart != max(start.UnixMilli(), key.CreatedAt) ||
			got.NextResetAt == nil || *got.NextResetAt != start.Add(24*time.Hour).UnixMilli() {
			t.Fatalf("incorrect period for %s: %+v", key.ID, got)
		}
	}
	assertMutation := func(response []byte) {
		t.Helper()
		var result struct {
			QuotaUsage map[string]json.RawMessage
		}
		if err := json.Unmarshal(response, &result); err != nil {
			t.Fatal(err)
		}
		for _, field := range []string{"sampledAt", "periodStart", "nextResetAt"} {
			if _, ok := result.QuotaUsage[field]; ok {
				t.Fatalf("mutation included period field %s: %s", field, response)
			}
		}
		if string(result.QuotaUsage["currentMinuteRequests"]) != "4" || string(result.QuotaUsage["dailyRequests"]) != "6" {
			t.Fatalf("mutation dropped usage counters: %s", response)
		}
	}
	assertMutation(request(http.MethodPut, "/a", "{\"name\":\"updated\"}"))
	assertMutation(request(http.MethodPost, "/a/revoke", ""))
}
