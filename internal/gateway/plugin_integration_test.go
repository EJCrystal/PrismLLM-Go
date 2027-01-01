package gateway

import (
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

// TestDetectionPlugins verifies discovery, default selection, execution and
// persistence through the same admin endpoints used by the web application.
func TestDetectionPlugins(t *testing.T) {
	if os.Getenv("PRISM_TEST_DATABASE_URL") == "" {
		t.Skip("requires PostgreSQL")
	}
	dir := t.TempDir()
	program := filepath.Join(dir, "fixture")
	if runtime.GOOS == "windows" {
		program += ".exe"
	}
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", program, "./testdata/plugin.go").CombinedOutput(); err != nil {
		t.Fatalf("build fixture: %v %s", err, out)
	}
	manifest := []byte(`{"id":"fixture","displayName":"Test plugin","apiVersion":1}`)
	if err := os.WriteFile(filepath.Join(dir, "fixture.plugin.json"), manifest, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("QUOTA_PLUGIN_DIR", dir)
	t.Setenv("IQ_JUDGE_PLUGIN_DIR", dir)
	t.Setenv("IQ_DEFAULT_JUDGE", "fixture")
	s, g := testAdminHandlers(t)
	judges := g.adminObject("GET", "iq-tests/judges", nil, 200)
	if judges["defaultJudgeId"] != "fixture" {
		t.Fatal(judges)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/responses" {
			t.Errorf("unexpected protocol: %s", r.URL.Path)
		}
		httpapi.JSON(w, 200, fields{"model": "test-model", "status": "completed", "output": []fields{
			{"type": "message", "role": "assistant", "content": []fields{{"type": "output_text", "text": "<svg><animateTransform/></svg>"}}},
		}})
	}))
	defer upstream.Close()
	created := g.create("channels", fields{
		"name": "plugin-test", "baseUrl": upstream.URL + "/v1", "credential": "dummy", "enabled": true,
		"models": []string{"test-model"}, "protocols": []string{"chat_completions", "responses"}, "quota": fields{"providerId": "fixture"},
	})
	id := created["id"].(string)
	quota := g.adminObject("POST", "channels/"+id+"/quota", nil, 200)
	if quota["remaining"] != "-1.25" || quota["message"] != "[REDACTED]" {
		t.Fatalf("quota response: %v", quota)
	}
	pelican := g.runDetection("iq-tests", fields{"channelId": id, "model": "test-model", "benchmark": "pelican"})
	judge, _ := pelican["judgeResult"].(fields)
	if pelican["verdict"] != "passed" || judge["judgeId"] != "fixture" || judge["score"] != 90.5 {
		t.Fatalf("plugin verdict: %v", judge)
	}
	input := fields{"channelId": id, "model": "test-model", "jobId": store.NewID()}
	first := g.runDetection("model-tests/fingerprint", input)
	if first["usage"] != nil {
		t.Fatalf("missing token counts reported as %v", first["usage"])
	}
	if _, err := s.db.Exec("UPDATE fingerprint_test_jobs SET completed_at=$1 WHERE job_id=$2", time.Now().Add(-48*time.Hour).UnixMilli(), input["jobId"]); err != nil {
		t.Fatal(err)
	}
	g.runDetection("model-tests/fingerprint", fields{"channelId": id, "model": "test-model"})
	replayed := g.adminObject("POST", "model-tests/fingerprint", input, 202)
	if replayed["runId"] != first["id"] {
		t.Fatalf("duplicate sampling after history cleanup: %v", replayed)
	}
}
