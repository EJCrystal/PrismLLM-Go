package routing

import (
	"testing"
	"time"
)

func TestClientActivitySamplesCurrentMinuteAndInFlight(t *testing.T) {
	minute := time.Now().Unix() / 60
	rt := &Router{rates: map[string]*rateState{
		"current":  {minute: minute, requests: 4, active: 2},
		"previous": {minute: minute - 2, requests: 6, active: 3},
		"upstream": {minute: minute, requests: 9, active: 8, channel: "channel"},
		"other":    {minute: minute, requests: 5, active: 1},
	}}
	now, usage := rt.ClientActivity([]string{"current", "previous", "upstream", "missing"})
	wantRequests := 0
	if now.Unix()/60 == minute {
		wantRequests = 4
	}
	if current := usage["current"]; current.CurrentMinuteRequests != wantRequests || current.ConcurrentRequests != 2 {
		t.Fatalf("current activity = %+v, want %d minute requests and 2 in flight", current, wantRequests)
	}
	if previous := usage["previous"]; previous.CurrentMinuteRequests != 0 || previous.ConcurrentRequests != 3 {
		t.Fatalf("previous activity = %+v, want 0 minute requests and 3 in flight", previous)
	}
	if len(usage) != 2 {
		t.Fatalf("activity must only contain requested caller keys: %+v", usage)
	}
}
