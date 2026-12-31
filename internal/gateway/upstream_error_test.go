package gateway

import (
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
)

func TestHTTPUpstreamErrorMapping(t *testing.T) {
	const anthropic = "{\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"vendor detail\"}}"
	const gemini = "{\"error\":{\"code\":503,\"status\":\"UNAVAILABLE\",\"message\":\"vendor detail\"}}"
	for _, tc := range []struct {
		name, upstream, downstream, body string
		status, wantStatus               int
		code, message                    string
		retry, native, pseudo            bool
	}{
		{"anthropic", protocol.Messages, protocol.Messages, anthropic, 529, 529, "overloaded_error", "上游服务不可用", true, true, false},
		{"converted anthropic", protocol.Messages, protocol.Chat, anthropic, 529, 502, "overloaded_error", "上游服务不可用", true, false, false},
		{"gemini", protocol.Gemini, protocol.Gemini, gemini, 503, 503, "503", "上游服务不可用", true, true, false},
		{"plain pseudo 400", protocol.Chat, protocol.Chat, "All upstream channels failed", 400, 502, "", "上游服务不可用", true, false, true},
		{"structured client error", protocol.Chat, protocol.Chat, "{\"error\":{\"type\":\"invalid_request_error\",\"message\":\"upstream error\"}}", 400, 400, "invalid_request_error", "上游返回错误 400", false, false, false},
		{"upstream timeout status", protocol.Chat, protocol.Chat, "{\"status\":\"UPSTREAM_TIMEOUT\"}", 408, 502, "UPSTREAM_TIMEOUT", "上游返回错误 408", false, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			turn, terminal := proxyTurn{}, streamTerminal{}
			turn.log.Protocol = tc.downstream
			f := turn.reportUpstream(tc.status, []byte(tc.body), time.Millisecond, &terminal, tc.upstream)
			if f.message != tc.message || f.retry != tc.retry || terminal.pseudo400 != tc.pseudo || terminal.pseudo400 && terminal.shapeRefused {
				t.Fatalf("failure = %+v, terminal = %+v", f, terminal)
			}
			if turn.log.UpstreamErrorCode != tc.code || turn.log.UpstreamErrorBody != tc.body {
				t.Fatalf("upstream diagnostics = %q, %q", turn.log.UpstreamErrorCode, turn.log.UpstreamErrorBody)
			}
			w := httptest.NewRecorder()
			f.respond(w, tc.downstream)
			if w.Code != tc.wantStatus || w.Header().Get("X-Prism-Error-Code") != "upstream_error" || !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
				t.Fatalf("response = %d, %v, %s", w.Code, w.Header(), w.Body)
			}
			if actual := w.Header().Get("Retry-After"); tc.retry && actual != "1" || !tc.retry && actual != "" {
				t.Fatalf("Retry-After = %q", actual)
			}
			if (w.Body.String() == tc.body) != tc.native || !tc.native && !strings.Contains(w.Body.String(), tc.message) {
				t.Fatalf("response body = %s", w.Body)
			}
		})
	}
}
