package redaction_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/EJCrystal/PrismLLM-Go/internal/redaction"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestComparisonFollowsBodyCapture(t *testing.T) {
	ctx := t.Context()
	db := testdb.Open(t)
	logs := requestlog.New(ctx, db)
	service := redaction.New(db, make([]byte, 32), logs)
	mux := http.NewServeMux()
	service.Register(mux)
	logs.Register(mux, service.HasComparison)
	request := func(method, path, body string) []byte {
		t.Helper()
		req := httptest.NewRequestWithContext(ctx, method, "/admin/api/"+path, strings.NewReader(body))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s %s returned %d: %s", method, path, w.Code, w.Body)
		}
		return w.Body.Bytes()
	}
	request("PUT", "redaction/settings", `{"enabled":true,"customWords":["orchid"]}`)
	for _, capture := range []bool{false, true} {
		if capture {
			request("PUT", "request-log-retention", `{"cleanupEnabled":false,"requestBodyLoggingEnabled":true}`)
		}
		session, err := service.Redact(ctx, []byte(`{"input":"orchid"}`), "client", "")
		if err != nil {
			t.Fatal(err)
		}
		if !session.Masked || strings.Contains(string(session.Body), "orchid") {
			t.Fatal("expected masked request body")
		}
		entry := requestlog.Entry{Alias: "test", Protocol: "responses", StatusCode: 200, Body: session.Body}
		logs.Prepare(ctx, &entry)
		tx, err := db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		id, err := entry.Insert(ctx, tx)
		if err != nil {
			tx.Rollback()
			t.Fatal(err)
		}
		if err := tx.Commit(); err != nil {
			t.Fatal(err)
		}
		if err := service.Finish(ctx, session, &entry, id); err != nil {
			t.Fatal(err)
		}
	}
	// Both lists show the most recent request first and must agree on capture.
	for _, endpoint := range []string{"request-logs", "redaction/requests"} {
		var items []struct{ RedactionComparisonAvailable bool }
		if err := json.Unmarshal(request("GET", endpoint, ""), &items); err != nil {
			t.Fatal(err)
		}
		if len(items) != 2 || !items[0].RedactionComparisonAvailable || items[1].RedactionComparisonAvailable {
			t.Fatalf("unexpected comparison flags for %s: %+v", endpoint, items)
		}
	}
}
