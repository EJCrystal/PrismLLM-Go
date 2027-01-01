package gateway

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

// TestBodyPolicyFrozenDuringUpload changes the database policy after the first
// upload chunk and checks the captured bytes and persisted size metadata.
// Like Kotlin's RequestBodyCapture, the request retains its original policy.
func TestBodyPolicyFrozenDuringUpload(t *testing.T) {
	for _, test := range []struct {
		name                                 string
		beforeEnabled, afterEnabled          bool
		beforeLimit, afterLimit, uploadLimit int
		wantBody, wantExact, wantTruncated   bool
	}{
		{name: "disable and enlarge during upload", beforeEnabled: true, beforeLimit: 64, afterLimit: 128, uploadLimit: 256 * 1024, wantBody: true, wantExact: true, wantTruncated: true},
		{name: "enable during upload", afterEnabled: true, beforeLimit: 64, afterLimit: 64, uploadLimit: 256 * 1024, wantExact: true},
		{name: "shrink during upload", beforeEnabled: true, afterEnabled: true, beforeLimit: 128, afterLimit: 64, uploadLimit: 256 * 1024, wantBody: true, wantExact: true},
		{name: "chunked body exceeds request limit", beforeEnabled: true, beforeLimit: 64, afterLimit: 128, uploadLimit: 80 * 1024, wantBody: true, wantTruncated: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			db := testdb.Open(t)
			t.Setenv("DURABLE_WRITE_DIRECTORY", t.TempDir())
			t.Setenv("QUOTA_PLUGIN_DIR", t.TempDir())
			t.Setenv("IQ_JUDGE_PLUGIN_DIR", t.TempDir())
			t.Setenv("REQUEST_BODY_LIMIT_BYTES", strconv.Itoa(test.uploadLimit))
			s, err := newServer(t.Context(), db, make([]byte, 32))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.transport.CloseIdleConnections)
			const key = "sk-gw-body-policy-test"
			if _, err := db.ExecContext(t.Context(), `insert into client_keys(id,name,key_hash,key_prefix,created_at) values ('client','Client',$1,'sk-gw',1)`, credential.Hash(key)); err != nil {
				t.Fatal(err)
			}
			setPolicy := func(enabled bool, limit int) {
				t.Helper()
				_, err := db.ExecContext(t.Context(), `insert into retention_settings(id,cleanup_enabled,request_body_logging_enabled,request_body_log_limit_kib,updated_at) values(1,true,$1,$2,1)
				 on conflict(id) do update set request_body_logging_enabled=$1,request_body_log_limit_kib=$2,updated_at=retention_settings.updated_at+1`, enabled, limit)
				if err != nil {
					t.Fatal(err)
				}
			}
			setPolicy(test.beforeEnabled, test.beforeLimit)
			raw, err := json.Marshal(fields{"model": "missing-model", "input": strings.Repeat("x", 96*1024)})
			if err != nil {
				t.Fatal(err)
			}
			switched := false
			body := &policySwitchReader{first: raw[:4096], rest: bytes.NewReader(raw[4096:]), switchPolicy: func() {
				switched = true
				setPolicy(test.afterEnabled, test.afterLimit)
			}}
			req := httptest.NewRequest("POST", "/v1/responses", body)
			req.ContentLength = -1
			req.Header.Set("Authorization", "Bearer "+key)
			w := httptest.NewRecorder()
			s.newTurn(w, req, protocol.Responses, nil).serve(nil)
			if !switched {
				t.Fatal("policy did not change while reading the request")
			}
			wantStatus := 404
			if !test.wantExact {
				wantStatus = 413
			}
			if w.Code != wantStatus {
				t.Fatalf("request returned %d, want %d: %s", w.Code, wantStatus, w.Body.String())
			}
			var size int
			var captured, exact, truncated bool
			var compressed []byte
			err = db.QueryRowContext(t.Context(), `select l.request_body_size_bytes,l.request_body_captured,l.request_body_size_exact,l.request_body_truncated,b.body_gzip
			 from request_logs l left join request_log_bodies b on b.log_id=l.id where l.request_id=$1`, w.Header().Get("X-Request-Id")).Scan(&size, &captured, &exact, &truncated, &compressed)
			wantSize := min(len(raw), test.uploadLimit+1)
			if err != nil || size != wantSize || captured != test.wantBody || exact != test.wantExact || truncated != test.wantTruncated {
				t.Fatalf("persisted capture: size=%d captured=%t exact=%t truncated=%t, err=%v", size, captured, exact, truncated, err)
			}
			if !test.wantBody {
				if compressed != nil {
					t.Fatal("enabling midway captured a request that started with capture disabled")
				}
				return
			}
			zr, err := gzip.NewReader(bytes.NewReader(compressed))
			if err != nil {
				t.Fatal(err)
			}
			defer zr.Close()
			persisted, err := io.ReadAll(zr)
			wantPrefix := raw[:min(wantSize, test.beforeLimit*1024)]
			if err != nil || !bytes.Equal(persisted, wantPrefix) {
				t.Fatalf("body did not retain original policy: got=%d want=%d, err=%v", len(persisted), len(wantPrefix), err)
			}
		})
	}
}

// policySwitchReader applies a settings change only after one chunk was read.
// It avoids timing-dependent sleeps while exercising the production upload path.
type policySwitchReader struct {
	first        []byte
	rest         io.Reader
	switchPolicy func()
}

// Read delivers the prefix before changing settings and consuming the suffix.
func (r *policySwitchReader) Read(p []byte) (int, error) {
	if len(r.first) != 0 {
		n := copy(p, r.first)
		r.first = r.first[n:]
		return n, nil
	}
	if r.switchPolicy != nil {
		r.switchPolicy()
		r.switchPolicy = nil
	}
	return r.rest.Read(p)
}
