package gateway

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

// Exercise the admin handlers in isolation. Authentication is covered by TestGatewayRoundTrip.
func testAdminHandlers(t *testing.T) (*Server, *gatewayTest) {
	t.Helper()
	s, err := newServer(t.Context(), testdb.Open(t), make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.transport.CloseIdleConnections)
	mux := http.NewServeMux()
	s.registerChannels(mux)
	s.detection.Register(mux)
	s.health.Register(mux)
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	client := server.Client()
	client.Timeout = 10 * time.Second
	return s, &gatewayTest{T: t, url: server.URL, client: client}
}

func (g *gatewayTest) adminObject(method, path string, input any, status int) fields {
	g.Helper()
	var result fields
	if err := json.Unmarshal(g.call(method, "/admin/api/"+path, input, status), &result); err != nil {
		g.Fatal(err)
	}
	return result
}

func (g *gatewayTest) testChannel(baseURL string) string {
	g.Helper()
	ch := g.create("channels", fields{
		"name": "test-channel", "baseUrl": baseURL, "credential": "dummy",
		"models": []string{"test-model"}, "protocols": []string{"chat_completions"}, "enabled": true,
	})
	id, _ := ch["id"].(string)
	if id == "" {
		g.Fatal("missing channel ID")
	}
	return id
}

func (g *gatewayTest) runDetection(path string, input fields) fields {
	g.Helper()
	job := g.adminObject("POST", path, input, 202)
	key, _ := job["jobId"].(string)
	if key == "" {
		g.Fatal("missing detection job ID")
	}
	deadline := time.Now().Add(10 * time.Second)
	for job["status"] == "running" && time.Now().Before(deadline) {
		time.Sleep(20 * time.Millisecond)
		job = g.adminObject("GET", path+"/jobs/"+key, nil, 200)
	}
	if job["status"] != "completed" || job["runId"] == nil {
		g.Fatalf("%s job did not complete: %v", path, job)
	}
	if input["jobId"] != nil {
		replay := g.adminObject("POST", path, input, 202)
		if job["runId"] != replay["runId"] {
			g.Fatalf("replayed job returned a different run: %v", replay)
		}
	}
	return g.adminObject("GET", path+"/"+fmt.Sprint(job["runId"]), nil, 200)
}

func TestDetectionJobs(t *testing.T) {
	t.Setenv("MANXUE_ENABLED", "false")
	_, g := testAdminHandlers(t)
	var calls atomic.Int64
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		var req struct{ Messages []struct{ Content string } }
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || len(req.Messages) == 0 {
			t.Errorf("invalid detection request: %v", err)
			http.Error(w, "invalid messages", 400)
			return
		}
		content := "{\"answer\":21}"
		if strings.Contains(req.Messages[0].Content, "SVG") {
			content = "<svg><animateTransform/></svg>"
		}
		httpapi.JSON(w, 200, fields{
			"model":   "test-model",
			"choices": []fields{{"message": fields{"content": content, "role": "assistant"}}},
			"usage":   fields{"prompt_tokens": 15, "completion_tokens": 10, "total_tokens": 25},
		})
	}))
	defer upstream.Close()
	id := g.testChannel(upstream.URL)
	candy := g.runDetection("iq-tests", fields{"channelId": id, "model": "test-model", "benchmark": "candy", "useQuestionBank": true})
	if candy["verdict"] != "passed" || candy["actualAnswer"] != "21" {
		t.Fatalf("candy: %v", candy)
	}
	pelican := g.runDetection("iq-tests", fields{"channelId": id, "model": "test-model", "benchmark": "pelican", "judgeId": "local"})
	if pelican["verdict"] != "review" || pelican["html"] == nil {
		t.Fatalf("pelican: %v", pelican)
	}
	updated := g.adminObject("PUT", "iq-tests/"+fmt.Sprint(pelican["id"])+"/manual-verdict", fields{"verdict": "passed", "score": 4}, 200)
	if updated["verdict"] != "passed" || updated["manualScore"] != float64(4) {
		t.Fatalf("manual verdict: %v", updated)
	}
	var runs []fields
	if err := json.Unmarshal(g.call("GET", "/admin/api/iq-tests", nil, 200), &runs); err != nil || len(runs) != 2 {
		t.Fatalf("got %d IQ runs, want 2 (error: %v)", len(runs), err)
	}
	fp := g.runDetection("model-tests/fingerprint", fields{"channelId": id, "model": "test-model", "jobId": store.NewID()})
	// Two IQ questions and three fingerprint prompts. Replaying the job must not contact the upstream again.
	if fp["decision"] != "unscorable" || calls.Load() != 5 {
		t.Fatalf("fingerprint decision = %v, upstream calls = %d", fp["decision"], calls.Load())
	}
}

func TestChannelHealthCountsRetries(t *testing.T) {
	s, g := testAdminHandlers(t)
	id := g.testChannel("https://channel.invalid")
	ctx := t.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback()
	entry := requestlog.Entry{
		RequestID: store.NewID(), CreatedAt: time.Now().UnixMilli() - 500, Alias: "test-model", Protocol: "chat_completions", StatusCode: 200, ChannelID: id,
		Attempts: []requestlog.Attempt{
			{ChannelID: id, StatusCode: 502, ElapsedMs: 500},
			{ChannelID: id, StatusCode: 200, ElapsedMs: 125, FirstTokenMs: 10},
		},
		Stream: true, UsageKnown: true,
	}
	s.logs.Prepare(ctx, &entry)
	if _, err = entry.Insert(ctx, tx); err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	g.call("GET", "/admin/api/channel-health", nil, 200)
	detail := g.adminObject("GET", "channels/"+id+"/health?window=24h", nil, 200)
	trend, _ := detail["trend"].([]any)
	failures, _ := detail["errors"].([]any)
	if len(trend) != 24 || len(failures) != 1 {
		t.Fatalf("got %d hourly buckets and %d errors, want 24 and 1", len(trend), len(failures))
	}
	recent, err := s.health.Recent(ctx)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := recent[id]
	if snapshot.State != "CRITICAL" || snapshot.Metrics.Attempts != 2 || snapshot.Metrics.Failures != 1 {
		t.Fatalf("recent health: %+v", snapshot)
	}
}
