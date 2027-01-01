package gateway

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
)

func TestAdminSnapshotsAndRoutingEvents(t *testing.T) {
	t.Setenv("ADMIN_USERNAME", "admin")
	password := rand.Text()
	t.Setenv("ADMIN_PASSWORD", password)
	t.Setenv("TRUSTED_PROXY_CIDRS", "127.0.0.1")
	t.Setenv("COOKIE_SECURE", "false")
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	s, g := testAdminHandlers(t)
	if err := s.admin.Bootstrap(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.ExecContext(t.Context(), `insert into admin_sessions(token_hash,username,csrf,expires_at,created_at)
		values('expired','admin','old',1,0)`); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(s.Handler())
	defer server.Close()
	g.url, g.client = server.URL, server.Client()
	g.client.Timeout = 10 * time.Second
	g.client.Jar, _ = cookiejar.New(nil)
	g.call("POST", "/admin/api/login", fields{"username": "admin", "password": password}, 200)
	var count int
	if err := s.db.QueryRowContext(t.Context(), "select count(*) from admin_sessions").Scan(&count); err != nil || count != 1 {
		t.Fatalf("sessions after login = %d, err = %v", count, err)
	}

	var version string
	for _, path := range []string{"channels", "model-prices", "model-default-prices"} {
		response, err := g.client.Get(server.URL + "/admin/api/" + path)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		got := response.Header.Get("X-Prism-Provider-Version")
		if response.StatusCode != 200 || got == "" || version != "" && got != version {
			t.Fatalf("%s snapshot status %d version %q, previous %q", path, response.StatusCode, got, version)
		}
		version = got
	}
	stream, err := g.client.Get(server.URL + "/admin/api/events")
	if err != nil {
		t.Fatal(err)
	}
	defer stream.Body.Close()
	scanner := bufio.NewScanner(stream.Body)
	readEvent := func(name string) string {
		t.Helper()
		for scanner.Scan() {
			if scanner.Text() == "event: "+name && scanner.Scan() {
				return strings.TrimPrefix(scanner.Text(), "data: ")
			}
		}
		t.Fatalf("missing event %s: %v", name, scanner.Err())
		return ""
	}
	var ready struct{ ProviderVersion string }
	if err := json.Unmarshal([]byte(readEvent("ready")), &ready); err != nil || ready.ProviderVersion != version {
		t.Fatalf("ready = %+v, want version %q, err = %v", ready, version, err)
	}
	s.routing.StartTrace(nil, &requestlog.Entry{CreatedAt: time.Now().UnixMilli()}).End(0)
	readEvent("routing")
	g.testChannel("https://channel.invalid")
	readEvent("providers")

	// CSRF rejections must keep the matched action and the actual network peer.
	request, err := http.NewRequest(http.MethodPost, server.URL+"/admin/api/client-keys/id/rotate", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("X-Forwarded-For", "192.0.2.10")
	response, err := g.client.Do(request)
	if err != nil {
		t.Fatal(err)
	}
	response.Body.Close()
	if response.StatusCode != 403 {
		t.Fatalf("unexpected rotate status %d", response.StatusCode)
	}
	if err := s.db.QueryRowContext(t.Context(), `select count(*) from admin_audit_logs
		where action='client_key.rotate' and status_code=403 and source_ip='127.0.0.1'`).Scan(&count); err != nil || count != 1 {
		t.Fatalf("matching audit entries = %d, err = %v", count, err)
	}
}
