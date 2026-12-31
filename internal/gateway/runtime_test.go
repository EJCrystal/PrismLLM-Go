package gateway

import (
	"bytes"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestHealthReady(t *testing.T) {
	db := testdb.Open(t)
	key := bytes.Repeat([]byte{1}, 32)
	check := func(server *Server, code int, want readiness) {
		t.Helper()
		w := httptest.NewRecorder()
		server.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/health/ready", nil))
		if w.Code != code || w.Body.String() != want.description {
			t.Fatalf("readiness returned %d %q, want %d %q", w.Code, w.Body.String(), code, want.description)
		}
	}

	dir := t.TempDir()
	t.Setenv("DURABLE_WRITE_DIRECTORY", dir)
	server, err := New(db, key)
	if err != nil {
		t.Fatal(err)
	}
	check(server, http.StatusOK, ready)
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	check(server, http.StatusServiceUnavailable, databaseUnavailable)

	file := filepath.Join(dir, "unwritable")
	if err := os.WriteFile(file, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DURABLE_WRITE_DIRECTORY", file)
	unavailable, err := New(db, key)
	if err != nil {
		t.Fatal(err)
	}
	check(unavailable, http.StatusServiceUnavailable, storageUnavailable)
	unavailable.stopping.Store(true)
	check(unavailable, http.StatusServiceUnavailable, shuttingDown)
}

func TestAdminStorageGate(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "unwritable")
	if err := os.WriteFile(dir, nil, 0600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("DURABLE_WRITE_DIRECTORY", dir)
	server, err := New(nil, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	handler := server.adminStorageGate(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	for _, tc := range []struct {
		method, path string
		want         int
	}{
		{http.MethodGet, "/admin/api/readiness", http.StatusUnauthorized},
		{http.MethodPost, "/admin/api/logout", http.StatusUnauthorized},
		{http.MethodPost, "/admin/api/login", http.StatusServiceUnavailable},
		{http.MethodPut, "/admin/api/account/password", http.StatusServiceUnavailable},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.want {
			t.Errorf("%s %s returned %d, want %d", tc.method, tc.path, w.Code, tc.want)
		}
		if tc.want == http.StatusServiceUnavailable && w.Header().Get("X-Prism-Error-Code") != "durable_storage_unavailable" {
			t.Error("unexpected error code for unavailable storage")
		}
	}
}

func TestJournalStorageRequiredForReadiness(t *testing.T) {
	db := testdb.Open(t)
	for _, journal := range []string{"key-outcome-v1", "admin-audit-v1"} {
		t.Run(journal, func(t *testing.T) {
			checkJournalStorageGate(t, db, journal)
		})
	}
}

func checkJournalStorageGate(t *testing.T, db *sql.DB, journal string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("DURABLE_WRITE_DIRECTORY", dir)
	if err := os.WriteFile(filepath.Join(dir, journal), nil, 0600); err != nil {
		t.Fatal(err)
	}
	server, err := New(db, bytes.Repeat([]byte{1}, 32))
	if err != nil {
		t.Fatal(err)
	}
	if !server.usage.StorageReady() || server.durableStorageStatus().Ready {
		t.Fatal("one unavailable journal should block readiness")
	}
	handler := server.Handler()
	for _, tc := range []struct {
		method, path string
		code         int
		body         string
	}{
		{http.MethodGet, "/health/ready", http.StatusServiceUnavailable, storageUnavailable.description},
		{http.MethodPost, "/admin/api/login", http.StatusServiceUnavailable, "durable_storage_unavailable"},
		{http.MethodGet, "/metrics", http.StatusOK, "gateway_durable_write_storage_ready 0"},
	} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest(tc.method, tc.path, nil))
		if w.Code != tc.code || !strings.Contains(w.Body.String(), tc.body) {
			t.Errorf("%s %s returned HTTP %d, want %d and %q in body", tc.method, tc.path, w.Code, tc.code, tc.body)
		}
	}
}
