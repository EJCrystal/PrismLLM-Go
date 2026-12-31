package gateway

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestNotificationQueueAndAlerts(t *testing.T) {
	s, g := testAdminHandlers(t)
	db := s.db
	ctx := t.Context()
	check := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	request := func(method, path string, body any, expect int) []byte {
		t.Helper()
		response := g.call(method, "/admin/api/notification-"+path, body, expect)
		if bytes.Contains(response, []byte("private-test")) {
			t.Fatalf("%s %s returned a credential", method, path)
		}
		return response
	}
	channelID := g.testChannel("https://channel.invalid")
	channel, err := s.loadChannel(ctx, channelID)
	check(err)
	keyID := channel.Keys[0].ID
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
	var resp notificationTarget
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
	claim := func(expect string) notificationTask {
		t.Helper()
		tasks, err := s.claimNotifications(ctx, 4)
		check(err)
		if len(tasks) != 1 || tasks[0].event.Type != expect {
			t.Fatalf("want one %s task, got %v", expect, tasks)
		}
		return tasks[0]
	}
	first := claim("notification.test")
	check(s.completeNotification(ctx, first, notificationResult{status: 429, retry: true, code: "rate_limited"}))
	request("POST", path+"/test", nil, 202)
	tasks, err := s.claimNotifications(ctx, 4)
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
	check(s.completeNotification(ctx, retry, notificationResult{status: 200}))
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
		check(notifyKeyChange(ctx, tx, keyID, "ACTIVE", "manual"))
		if commit {
			check(tx.Commit())
		} else {
			check(tx.Rollback())
		}
	}
	var processed uint64
	attempt := logAttempt{ChannelID: channelID, ChannelKeyID: keyID, UpstreamModel: "test-model"}
	for _, status := range []int{500, 500, 500, 200} {
		attempt.StatusCode = status
		s.observeNotification(attempt)
		select {
		case observation := <-s.notifications.observations:
			check(s.handleObservation(ctx, observation, &processed))
		default:
			t.Fatal("attempt not recorded")
		}
	}
	check(s.refreshNotifications(ctx))
	for _, state := range []string{"NO_CREDENTIALS", "HEALTHY"} {
		snapshot := healthSnapshot{State: state, Metrics: healthMetrics{Attempts: 20}}
		check(s.updateHealthAlert(ctx, channelID, snapshot, s.notifications.updated))
	}
	var page struct{ Total int }
	check(json.Unmarshal(request("GET", "deliveries?targetId="+resp.ID, nil, 200), &page))
	if page.Total != 7 {
		t.Fatalf("got %d deliveries, want 2 tests and 5 alerts", page.Total)
	}
	for _, expect := range []string{"key.disabled", "attempt.consecutive_failures", "attempt.recovered", "channel.unhealthy", "channel.recovered"} {
		check(s.completeNotification(ctx, claim(expect), notificationResult{status: 204}))
	}
	request("DELETE", path, nil, 204)
	request("PUT", "settings", fields{"enabled": false}, 200)
}
