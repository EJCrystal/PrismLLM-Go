package metrics

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestScrapeGatewayRequestLabels(t *testing.T) {
	metrics := New()
	metrics.Request("user-controlled-model", "", http.StatusNotFound, 50, true)
	metrics.Request("canonical-alias", "channel-id", http.StatusOK, 100, true)
	metrics.FirstToken("canonical-alias", "channel-name", 26000)

	w := httptest.NewRecorder()
	metrics.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("scrape returned %d", w.Code)
	}
	body := w.Body.String()
	if strings.Contains(body, "user-controlled-model") {
		t.Error("unresolved request models appeared in label values")
	}
	for _, want := range []string{
		"gateway_requests_total{alias=\"unresolved\",channel=\"none\",outcome=\"error\",status=\"404\"} 1",
		"gateway_requests_total{alias=\"canonical-alias\",channel=\"channel-id\",outcome=\"error\",status=\"200\"} 1",
		"gateway_ttft_seconds_bucket{alias=\"canonical-alias\",channel=\"channel-name\",le=\"30\"} 1",
	} {
		if !strings.Contains(body, want) {
			t.Errorf("scrape does not contain %q", want)
		}
	}
}

func TestScrapeKeyOutcomeWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		m := New()
		scrape := func() string {
			w := httptest.NewRecorder()
			m.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
			if w.Code != http.StatusOK {
				t.Fatalf("scrape returned %d", w.Code)
			}
			return w.Body.String()
		}
		m.KeyOutcomeWait("", time.Second)
		if strings.Contains(scrape(), "gateway_key_outcome_wait_seconds") {
			t.Fatal("no wait result creates a metric series")
		}
		for _, result := range []string{"confirmed", "timeout", "failure_pending", "database_unavailable"} {
			m.KeyOutcomeWait(result, 250*time.Millisecond)
			m.KeyOutcomeWait(result, 500*time.Millisecond)
		}

		check := func(body, suffix, result, value string) {
			want := "gateway_key_outcome_wait_seconds_" + suffix + "{result=\"" + result + "\"} " + value + "\n"
			if !strings.Contains(body, want) {
				t.Errorf("scrape does not contain %q", want)
			}
		}
		body := scrape()
		for _, result := range []string{"confirmed", "timeout", "failure_pending", "database_unavailable"} {
			check(body, "count", result, "2")
			check(body, "sum", result, "0.75")
			check(body, "max", result, "0.5")
		}

		time.Sleep(3 * time.Minute)
		body = scrape()
		check(body, "count", "confirmed", "2")
		check(body, "sum", "confirmed", "0.75")
		check(body, "max", "confirmed", "0")
	})
}
