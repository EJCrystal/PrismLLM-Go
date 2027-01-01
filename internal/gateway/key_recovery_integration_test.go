package gateway

import (
	"net/http/httptest"
	"strconv"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/client"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
)

func TestCandidateTargetOrderAndRetryAfter(t *testing.T) {
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	s, g := testAdminHandlers(t)
	ch := g.create("channels", fields{
		"name": "ordered", "baseUrl": "https://example.test/v1", "credential": "dummy", "enabled": true,
		"models": []string{"test-model"}, "protocols": []string{protocol.Messages, protocol.Chat},
	})
	req := httptest.NewRequest("POST", "/v1/responses", nil)
	w := httptest.NewRecorder()
	turn := s.newTurn(w, req, protocol.Responses, nil)
	turn.log.Alias = "test-model"
	turn.client = &client.Key{ID: "caller"}
	turn.client.AccessPolicy.Channels.Mode = "unrestricted"
	turn.client.AccessPolicy.ChannelKeys.Mode = "unrestricted"
	turn.client.AccessPolicy.Models.Mode = "unrestricted"
	pool, f := turn.candidates(t.Context())
	if f != nil || len(pool) != 1 || pool[0].Target != protocol.Messages {
		t.Fatalf("ordered conversion: %+v, %+v", pool, f)
	}
	now := time.Now()
	_, err := s.db.ExecContext(t.Context(), `update channel_keys set state='AUTO_TEMPORARY',auto_disable_until=$2,probe_until=$3 where channel_id=$1`,
		ch["id"], now.Add(-time.Minute).UnixMilli(), now.Add(30*time.Second).UnixMilli())
	if err != nil {
		t.Fatal(err)
	}
	_, f = turn.candidates(t.Context())
	if f == nil || f.status != 503 || f.code != "model_credentials_unavailable" {
		t.Fatalf("unavailable: %+v", f)
	}
	f.respond(w, protocol.Responses)
	seconds, err := strconv.Atoi(w.Header().Get("Retry-After"))
	if err != nil || seconds < 1 || seconds > 30 {
		t.Fatalf("Retry-After = %d (%v)", seconds, err)
	}
}
