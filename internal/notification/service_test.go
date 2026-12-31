package notification

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/health"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestQueueAndAlerts(t *testing.T) {
	db := testdb.Open(t)
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	const channelID = "channel-test"
	const keyID = "key-test"
	_, err := db.ExecContext(ctx, `insert into channels (id,name,base_url,created_at,updated_at) values ($1,'test channel','https://channel.invalid',0,0)`, channelID)
	check(err)
	_, err = db.ExecContext(ctx, `insert into channel_keys (id,channel_id,name,credential_ciphertext,credential_nonce,credential_key_version,state,created_at,updated_at)
 values ($1,$2,'test key','','',1,'ACTIVE',0,0)`, keyID, channelID)
	check(err)
	vault, err := credential.New(make([]byte, 32))
	check(err)
	state := "NO_CREDENTIALS"
	s := New(db, vault, func(context.Context) (map[string]health.Snapshot, error) {
		return map[string]health.Snapshot{channelID: {State: state, Metrics: health.Metrics{Attempts: 20}}}, nil
	})
	mux := http.NewServeMux()
	s.Register(mux)
	request := func(method, path string, body any, expect int) []byte {
		t.Helper()
		raw, err := json.Marshal(body)
		check(err)
		req := httptest.NewRequestWithContext(ctx, method, "/admin/api/notification-"+path, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, req)
		response := w.Body.Bytes()
		if w.Code != expect {
			t.Fatalf("%s %s returned %d, want %d", method, path, w.Code, expect)
		}
		if bytes.Contains(response, []byte("private-test")) {
			t.Fatalf("%s %s returned a credential", method, path)
		}
		return response
	}
	request("GET", "settings", nil, 200)
	request("PUT", "settings", fields{"enabled": true, "consecutiveFailureThreshold": 2}, 200)
	request("POST", "targets", fields{"name": "invalid", "type": "feishu", "templateBody": "{{bad}}"}, 400)
	request("POST", "targets", fields{"name": "invalid", "type": "webhook", "credentials": fields{"url": "http://localhost"}}, 400)
	// Simulate delivery results directly so the webhook never receives a network request.
	body := fields{
		"name": "X", "type": "webhook", "channelIds": []string{channelID},
		"credentials": fields{
			"url":         "https://recipient.example.invalid/private-test",
			"bearerToken": "private-test", "signingSecret": "private-test",
		},
	}
	var resp target
	check(json.Unmarshal(request("POST", "targets", body, 201), &resp))
	if !resp.Credentials["urlConfigured"] || !resp.Credentials["bearerTokenConfigured"] || !resp.Credentials["signingSecretConfigured"] || resp.ID == "" {
		t.Fatal(resp)
	}
	path := "targets/" + resp.ID
	request("GET", "targets", nil, 200)
	request("POST", path+"/test", nil, 202)
	edit := fields{"revision": 1, "name": "X", "type": "webhook", "channelIds": []string{channelID}}
	check(json.Unmarshal(request("PUT", path, edit, 200), &resp))
	if resp.Revision != 1 {
		t.Fatalf("unchanged target advanced to revision %d", resp.Revision)
	}
	claim := func(expect string) deliveryTask {
		t.Helper()
		tasks, err := s.claim(ctx, 4)
		check(err)
		if len(tasks) != 1 || tasks[0].event.Type != expect {
			t.Fatalf("want one %s task, got %v", expect, tasks)
		}
		return tasks[0]
	}
	first := claim("notification.test")
	check(s.complete(ctx, first, deliveryResult{status: 429, retry: true, code: "rate_limited"}))
	request("POST", path+"/test", nil, 202)
	tasks, err := s.claim(ctx, 4)
	check(err)
	if len(tasks) != 0 {
		t.Fatal("a later delivery overtook the retry")
	}
	_, err = db.ExecContext(ctx, "update notification_deliveries set next_attempt_at=0 where id=$1", first.id)
	check(err)
	retry := claim("notification.test")
	if retry.id != first.id || retry.attempts != 2 {
		t.Fatalf("unexpected retry: %+v", retry)
	}
	check(s.complete(ctx, retry, deliveryResult{status: 200}))
	edit["name"] = "Y"
	check(json.Unmarshal(request("PUT", path, edit, 200), &resp))
	if resp.Revision != 2 || !bytes.Contains(resp.Latest, []byte("cancelled")) {
		t.Fatalf("edited target did not cancel pending delivery: %v", resp)
	}
	request("PUT", path, edit, 409)

	// A rolled back key update must roll back its notification too.
	for _, commit := range []bool{false, true} {
		tx, err := db.BeginTx(ctx, nil)
		check(err)
		defer tx.Rollback()
		_, err = tx.ExecContext(ctx, "update channel_keys set state='MANUAL_DISABLED' where id=$1", keyID)
		check(err)
		check(KeyChange(ctx, tx, keyID, "ACTIVE", "manual"))
		if commit {
			check(tx.Commit())
		} else {
			check(tx.Rollback())
		}
	}
	var processed uint64
	attempt := requestlog.Attempt{ChannelID: channelID, ChannelKeyID: keyID, UpstreamModel: "test-model"}
	for _, status := range []int{500, 500, 500, 200} {
		attempt.StatusCode = status
		s.Observe(attempt)
		select {
		case observation := <-s.queue.observations:
			check(s.handleObservation(ctx, observation, &processed))
		default:
			t.Fatal("attempt not recorded")
		}
	}
	check(s.refresh(ctx))
	state = "HEALTHY"
	check(s.refresh(ctx))
	var page struct{ Total int }
	check(json.Unmarshal(request("GET", "deliveries?targetId="+resp.ID, nil, 200), &page))
	if page.Total != 7 {
		t.Fatalf("got %d deliveries, want 2 tests and 5 alerts", page.Total)
	}
	for _, expect := range []string{"key.disabled", "attempt.consecutive_failures", "attempt.recovered", "channel.unhealthy", "channel.recovered"} {
		check(s.complete(ctx, claim(expect), deliveryResult{status: 204}))
	}
	request("DELETE", path, nil, 204)
	request("PUT", "settings", fields{"enabled": false}, 200)
}
