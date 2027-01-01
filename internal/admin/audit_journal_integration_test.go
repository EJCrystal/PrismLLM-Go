package admin

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/metrics"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

const rejectAudit = "alter table admin_audit_logs add constraint blocked_audit check (false) not valid"
const allowAudit = "alter table admin_audit_logs drop constraint blocked_audit"

func TestLegacyAuditReplayUsesKotlinReceiptAndTimestamp(t *testing.T) {
	db := testdb.Open(t)
	s := New(t.Context(), db, nil, nil)
	payload := []byte(`{
		"kind":"audit", "id":"aa369fa5-f954-444f-8aee-a38319a6946e", "createdAt":555, "requestId":"",
		"audit":{"actor":null,"action":"client_key.rotate","method":"POST","path":"/admin/api/client-keys/id/rotate",
		"statusCode":403,"requestId":"legacy-audit","sourceIp":null,"errorCode":"csrf_invalid",
		"details":{"enabled":false},"createdAt":444}
	}`)
	execAuditSQL(t, db, rejectAudit)
	if err := s.ReplayLegacy(t.Context(), payload); err == nil {
		t.Fatal("replay acknowledged a failed audit write")
	}
	assertAuditCount(t, db, 0, "select count(*) from durable_admin_audit_receipts")
	execAuditSQL(t, db, allowAudit)
	for range 2 {
		if err := s.ReplayLegacy(t.Context(), payload); err != nil {
			t.Fatal(err)
		}
	}
	assertAuditCount(t, db, 1, `select count(*) from durable_admin_audit_receipts
		where event_id='aa369fa5-f954-444f-8aee-a38319a6946e' and created_at=444`)
	assertAuditCount(t, db, 1, `select count(*) from admin_audit_logs where actor is null and source_ip is null
		and action='client_key.rotate' and method='POST' and path='/admin/api/client-keys/id/rotate'
		and status_code=403 and result='failure' and request_id='legacy-audit' and error_code='csrf_invalid'
		and created_at=444 and details::jsonb='{"enabled":false}'::jsonb`)
}

func TestAuditJournalReplaysAfterRestart(t *testing.T) {
	db := testdb.Open(t)
	newService := setupAuditJournal(t, db)
	s := newService()
	execAuditSQL(t, db, rejectAudit)
	serveAuditedChange(t, s, "recover-me")
	assertAuditFailures(t, s, 0)
	status := s.AuditStorage()
	if !status.Ready || status.Pending != 1 || status.Unpersisted != 0 || status.Oldest.IsZero() {
		t.Fatalf("audit not queued durably: %+v", status)
	}
	assertAuditCount(t, db, 0, "select count(*) from admin_audit_logs")
	assertAuditCount(t, db, 0, "select count(*) from durable_admin_audit_receipts")
	files, err := os.ReadDir(s.audits.dir)
	if err != nil || len(files) != 1 {
		t.Fatalf("journal files: %v, error: %v", files, err)
	}
	name := files[0].Name()
	path := filepath.Join(s.audits.dir, name)
	encrypted, err := os.ReadFile(path)
	if err != nil || bytes.Contains(encrypted, []byte("recover-me")) {
		t.Fatalf("journal did not store encrypted audit metadata: %v", err)
	}
	original, err := s.audits.read(name)
	if err != nil || original.Path != "/admin/api/test" || string(original.Details) != `{"changed":true}` {
		t.Fatalf("unexpected decoded audit: %v", err)
	}
	execAuditSQL(t, db, allowAudit)
	restarted := newService()
	if status := restarted.AuditStorage(); status.Pending != 1 || !status.Oldest.Equal(time.UnixMilli(original.CreatedAt)) {
		t.Fatalf("restart lost the pending event: %+v", status)
	}
	drainAuditJournal(t, restarted)
	assertAuditCount(t, db, 1, `select count(*) from admin_audit_logs where actor='admin'
		and action='settings.test' and method='PUT' and path='/admin/api/test' and status_code=202 and result='success'
		and request_id='recover-me' and source_ip='192.0.2.30' and error_code is null
		and created_at=$1 and details::jsonb='{"changed":true}'::jsonb`, original.CreatedAt)
	assertAuditCount(t, db, 1, "select count(*) from durable_admin_audit_receipts where event_id=$1 and created_at=$2", original.ID, original.CreatedAt)

	// Simulate a crash after the database commits and before file deletion.
	if err := os.WriteFile(path, encrypted, 0600); err != nil {
		t.Fatal(err)
	}
	drainAuditJournal(t, newService())
	assertAuditCount(t, db, 1, "select count(*) from admin_audit_logs")
	assertAuditCount(t, db, 1, "select count(*) from durable_admin_audit_receipts")
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("replayed file remains: %v", err)
	}
}

func TestAuditJournalRecoversFromDiskError(t *testing.T) {
	db := testdb.Open(t)
	newService := setupAuditJournal(t, db)
	s := newService()
	if err := os.Remove(s.audits.dir); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(s.audits.dir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	serveAuditedChange(t, s, "db-still-available")
	assertAuditFailures(t, s, 0)
	if status := s.AuditStorage(); status.Ready || status.Pending != 0 || status.Unpersisted != 0 {
		t.Fatalf("audit committed by PostgreSQL was retained: %+v", status)
	}
	assertAuditCount(t, db, 1, "select count(*) from admin_audit_logs where request_id='db-still-available'")
	execAuditSQL(t, db, rejectAudit)
	serveAuditedChange(t, s, "memory-then-disk")
	assertAuditFailures(t, s, 1)
	if status := s.AuditStorage(); status.Ready || status.Pending != 1 || status.Unpersisted != 1 {
		t.Fatalf("failed audit not buffered: %+v", status)
	}
	if err := os.Remove(s.audits.dir); err != nil {
		t.Fatal(err)
	}
	// PostgreSQL is still unavailable for audit writes while shutdown flushes to disk.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	s.RunAuditJournal(ctx)
	if status := s.AuditStorage(); status.Pending != 1 || status.Unpersisted != 0 {
		t.Fatalf("shutdown did not sync pending audit: %+v", status)
	}
	assertAuditCount(t, db, 0, "select count(*) from admin_audit_logs where request_id='memory-then-disk'")
	execAuditSQL(t, db, allowAudit)
	drainAuditJournal(t, newService())
	assertAuditCount(t, db, 1, "select count(*) from admin_audit_logs where request_id='memory-then-disk'")
}

func setupAuditJournal(t *testing.T, db *sql.DB) func() *Service {
	t.Helper()
	t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
	vault, err := credential.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	execAuditSQL(t, db, `insert into admin_sessions(token_hash,username,csrf,expires_at,created_at)
		values($1,'admin','test-csrf',$2,1)`, credential.Hash("test-session"), time.Now().Add(time.Hour).UnixMilli())
	return func() *Service {
		s := New(t.Context(), db, func(r *http.Request) string { return r.RemoteAddr }, nil)
		s.SetMetrics(metrics.New())
		s.EnableAuditJournal(vault)
		return s
	}
}

func assertAuditFailures(t *testing.T, s *Service, want int) {
	t.Helper()
	w := httptest.NewRecorder()
	s.metrics.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !strings.Contains(w.Body.String(), "\ngateway_admin_audit_write_failures_total "+strconv.Itoa(want)+"\n") {
		t.Fatalf("expected %d audit failures in metrics", want)
	}
}

func serveAuditedChange(t *testing.T, s *Service, requestID string) {
	t.Helper()
	r := httptest.NewRequest(http.MethodPut, "/admin/api/test?secret=never-record", nil)
	r.AddCookie(&http.Cookie{Name: "gw_session", Value: "test-session"})
	r.Header.Set("X-CSRF-Token", "test-csrf")
	r.RemoteAddr = "192.0.2.30"
	w := httptest.NewRecorder()
	w.Header().Set("X-Request-Id", requestID)
	s.Auth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Audit(r, "settings.test", "", "", map[string]bool{"changed": true})
		w.WriteHeader(http.StatusAccepted)
	})).ServeHTTP(w, r)
	if w.Code != http.StatusAccepted {
		t.Fatalf("admin PUT returned %d: %s", w.Code, w.Body.String())
	}
}

func drainAuditJournal(t *testing.T, s *Service) {
	t.Helper()
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.RunAuditJournal(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); {
		if s.AuditStorage().Pending == 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("audit journal did not drain: %+v", s.AuditStorage())
}

func execAuditSQL(t *testing.T, db *sql.DB, query string, args ...any) {
	t.Helper()
	if _, err := db.ExecContext(t.Context(), query, args...); err != nil {
		t.Fatal(err)
	}
}

func assertAuditCount(t *testing.T, db *sql.DB, want int, query string, args ...any) {
	t.Helper()
	var got int
	if err := db.QueryRowContext(t.Context(), query, args...).Scan(&got); err != nil || got != want {
		t.Fatalf("audit count %d, want %d: %v", got, want, err)
	}
}
