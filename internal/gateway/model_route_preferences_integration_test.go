package gateway

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"reflect"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestGatewayModelRoutePreferredCredentials(t *testing.T) {
	db := testdb.Open(t)
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	t.Setenv("COOKIE_SECURE", "false")
	t.Setenv("ADMIN_USERNAME", "admin")
	t.Setenv("MAX_ATTEMPTS", "3")
	password := rand.Text()
	t.Setenv("ADMIN_PASSWORD", password)
	s, err := newServer(t.Context(), db, make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.transport.CloseIdleConnections)
	if err := s.admin.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	g := gatewayTest{T: t, url: server.URL, client: server.Client()}
	g.client.Timeout = 10 * time.Second
	g.client.Jar, _ = cookiejar.New(nil)
	g.call("POST", "/admin/api/login", fields{"username": "admin", "password": password}, http.StatusOK)
	g.key = g.create("client-keys", fields{"name": "tester"})["key"].(string)

	var mu sync.Mutex
	var attempts []string
	var recoverPrimary atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authorization := r.Header.Get("Authorization")
		mu.Lock()
		attempts = append(attempts, authorization)
		mu.Unlock()
		switch authorization {
		case "Bearer preferred-key":
			http.Error(w, "rate limited", http.StatusTooManyRequests)
			return
		case "Bearer same-channel":
			if !recoverPrimary.Load() {
				http.Error(w, "temporarily down", http.StatusServiceUnavailable)
				return
			}
		case "Bearer alternate-channel":
			if recoverPrimary.Load() {
				http.Error(w, "temporarily down", http.StatusServiceUnavailable)
				return
			}
		}
		httpapi.JSON(w, http.StatusOK, fields{"model": "upstream", "choices": []fields{{
			"message": fields{"role": "assistant", "content": "channel fallback"}, "finish_reason": "stop",
		}}, "usage": fields{"prompt_tokens": 2, "completion_tokens": 1}})
	}))
	defer upstream.Close()
	channels := func(name string, keys ...string) fields {
		t.Helper()
		credentials := []fields{}
		for _, key := range keys {
			credentials = append(credentials, fields{"name": key, "credential": key, "models": []string{"upstream"}})
		}
		return g.create("channels", fields{"name": name, "enabled": true, "baseUrl": upstream.URL,
			"protocols": []string{"chat_completions"}, "keys": credentials,
			"modelMappings": []fields{{"upstreamModel": "upstream", "canonicalModelId": "alias"}}})
	}
	primary := channels("primary", "same-channel", "preferred-key")
	alternate := channels("alternate", "alternate-channel")
	var preferredKey any
	for _, item := range primary["keys"].([]any) {
		key := item.(map[string]any)
		if key["name"] == "preferred-key" {
			preferredKey = key["id"]
		}
	}
	if preferredKey == nil {
		t.Fatal("preferred key missing from channel")
	}
	const endpoint = "/admin/api/model-routes"
	channelIDs := []any{primary["id"], alternate["id"]}
	g.call("PUT", endpoint, fields{"modelId": "alias", "expectedRevision": 0, "preferredChannelIds": channelIDs}, http.StatusOK)
	targets := []fields{{"channelId": primary["id"], "credentialId": preferredKey}, {"channelId": primary["id"]}, {"channelId": alternate["id"]}}
	g.call("PUT", endpoint, fields{"modelId": "alias", "expectedRevision": 1, "preferredTargets": []fields{targets[1], targets[0]}}, http.StatusBadRequest)
	g.call("PUT", endpoint, fields{"modelId": "alias", "expectedRevision": 1, "preferredTargets": nil}, http.StatusBadRequest)
	g.call("PUT", endpoint, fields{"modelId": "alias", "expectedRevision": 1, "preferredTargets": targets, "preferredChannelIds": channelIDs}, http.StatusBadRequest)
	detail := g.call("PUT", endpoint, fields{"modelId": "alias", "expectedRevision": 1, "preferredTargets": targets}, http.StatusOK)
	var saved fields
	if err := json.Unmarshal(detail, &saved); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(saved["preferredChannelIds"], channelIDs) || saved["revision"] != float64(2) {
		t.Fatalf("invalid legacy projection or revision: %s", detail)
	}
	if failure := g.call("PUT", endpoint, fields{"modelId": "alias", "expectedRevision": 2, "preferredChannelIds": channelIDs}, http.StatusConflict); !bytes.Contains(failure, []byte("model_route_targets_required")) {
		t.Fatalf("unexpected legacy conflict: %s", failure)
	}
	body := fields{"model": "alias", "messages": []fields{{"role": "user", "content": "hi"}}}
	if result := g.call("POST", "/v1/chat/completions", body, http.StatusOK); !bytes.Contains(result, []byte("channel fallback")) {
		t.Fatalf("missing fallback response: %s", result)
	}
	mu.Lock()
	got := append([]string(nil), attempts...)
	mu.Unlock()
	want := []string{"Bearer preferred-key", "Bearer same-channel", "Bearer alternate-channel"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("attempted %v, want %v", got, want)
	}

	recoverPrimary.Store(true)
	g.call("POST", "/v1/chat/completions", body, http.StatusOK)
	mu.Lock()
	got = append([]string(nil), attempts[len(want):]...)
	mu.Unlock()
	want = []string{"Bearer alternate-channel", "Bearer preferred-key", "Bearer same-channel"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("cooldown fallback attempted %v, want %v", got, want)
	}
	var live struct {
		Traces []struct {
			Candidates, FallbackCandidates, Skipped []fields
		}
	}
	if err := json.Unmarshal(g.call("GET", "/admin/api/routing/live", nil, http.StatusOK), &live); err != nil {
		t.Fatal(err)
	}
	if len(live.Traces) == 0 {
		t.Fatal("missing live trace for cooldown fallback")
	}
	trace := live.Traces[0]
	if len(trace.Candidates) != 1 || trace.Candidates[0]["channelId"] != alternate["id"] ||
		len(trace.FallbackCandidates) != 2 || trace.FallbackCandidates[0]["credentialId"] != preferredKey ||
		len(trace.Skipped) != 2 || trace.Skipped[0]["reason"] != "cooldown" || trace.Skipped[1]["reason"] != "cooldown" {
		t.Fatalf("live trace did not separate regular and cooldown candidates: %+v", trace)
	}

	policy := g.call("PUT", endpoint+"/credential-policy", fields{"modelId": "alias", "expectedRevision": 2,
		"channelId": primary["id"], "credentialId": preferredKey, "credentialType": "static", "weight": 25, "disabled": true}, http.StatusOK)
	var updated fields
	if err := json.Unmarshal(policy, &updated); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(saved["preferredTargets"], updated["preferredTargets"]) || updated["revision"] != float64(3) ||
		updated["effectiveRevision"] == saved["effectiveRevision"] || !bytes.Contains(policy, []byte("route_disabled")) {
		t.Fatalf("policy update changed preferences or failed to update effective route: %s", policy)
	}
	if _, err := db.ExecContext(t.Context(), "delete from channel_keys where id=$1", preferredKey); err != nil {
		t.Fatal(err)
	}
	var cleared struct {
		PreferredTargets []fields
		Revision         int64
	}
	if err := json.Unmarshal(g.call("GET", endpoint+"/detail?modelId=alias", nil, http.StatusOK), &cleared); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cleared.PreferredTargets, targets[1:]) || cleared.Revision != 4 {
		t.Fatalf("credential deletion left stale preferences: %+v", cleared)
	}
}
