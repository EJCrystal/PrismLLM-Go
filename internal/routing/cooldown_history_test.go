package routing

import "testing"

func TestCooldownHistoryBoundAndReportWindow(t *testing.T) {
	rt := New(nil)
	for at := range int64(cooldownHistoryCapacity + 30) {
		rt.cooldownHistory.record(cooldownChange{at: at, stateKey: "ch:channel", reason: "transient"})
	}
	if got := rt.CooldownEvents("channel", 0, 30); len(got) != 0 {
		t.Fatalf("oldest changes survived ring eviction: %+v", got)
	}
	got := rt.CooldownEvents("channel", 30, 33)
	if len(got) != 3 || got[0].At != 32 || got[1].At != 31 || got[2].At != 30 || got[2].Scope != "channel" {
		t.Fatalf("expected changes in half-open interval, newest first: %+v", got)
	}
	got = rt.CooldownEvents("channel", 0, 100)
	if len(got) != cooldownReportLimit || got[0].At != 99 || got[len(got)-1].At != 50 {
		t.Fatalf("expected 50 most recent changes in interval: %+v", got)
	}
	if got := rt.CooldownEvents("other", 0, 3000); len(got) != 0 {
		t.Fatalf("cooldown changes leaked between channels: %+v", got)
	}
}
