package keypolicy

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
)

func TestEquivalentKeyAutoDisableSettingsDoesNotAuditOrRevise(t *testing.T) {
	s := setupOutcomeJournal(t, 1)
	execOutcomeSQL(t, s.db, "update key_auto_disable_settings set revision=5, updated_at=123 where id=1")
	execOutcomeSQL(t, s.db, "insert into admin_sessions(token_hash,username,csrf,expires_at,created_at) values($1,'admin','csrf',$2,1)",
		credential.Hash("settings-test-session"), time.Now().Add(time.Hour).UnixMilli())
	mux := http.NewServeMux()
	s.Register(mux)
	auth := admin.New(t.Context(), s.db, func(r *http.Request) string { return r.RemoteAddr }, nil).Auth(mux)
	put := func(body, csrf string, status int) (meta struct{ Revision, UpdatedAt int64 }) {
		t.Helper()
		r := httptest.NewRequest(http.MethodPut, "/admin/api/key-auto-disable-settings", strings.NewReader(body))
		r.AddCookie(&http.Cookie{Name: "gw_session", Value: "settings-test-session"})
		r.Header.Set("X-CSRF-Token", csrf)
		r.RemoteAddr = "192.0.2.30"
		w := httptest.NewRecorder()
		w.Header().Set("X-Request-Id", "key-settings-test")
		auth.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("settings PUT: got %d, want %d: %s", w.Code, status, w.Body.String())
		}
		if status == http.StatusOK {
			if err := json.Unmarshal(w.Body.Bytes(), &meta); err != nil {
				t.Fatal(err)
			}
		}
		return meta
	}

	const equivalent = `{"enabled":true,"rules":[{"requestAction":"FAIL_FAST","action":"PERMANENT","statusCodes":[401],"bodyPatterns":[],"windowMinutes":5,"matchLogic":"AND","name":"凭据失效","id":"credential_failed"}]}`
	before := put(equivalent, "csrf", http.StatusOK)
	if before.Revision != 5 || before.UpdatedAt != 123 {
		t.Fatalf("equivalent PUT changed metadata: %+v", before)
	}
	scalarOutcome(t, s.db, 0, "select count(*) from admin_audit_logs")

	changed := strings.NewReplacer(`"enabled":true`, `"enabled":false`, `"statusCodes":[401]`, `"statusCodes":[403],"unknown":"ignored"`).Replace(equivalent)
	after := put(changed, "csrf", http.StatusOK)
	if after.Revision != before.Revision+1 || after.UpdatedAt <= before.UpdatedAt {
		t.Fatalf("changed PUT did not advance metadata: %+v", after)
	}
	if repeated := put(changed, "csrf", http.StatusOK); repeated != after {
		t.Fatalf("repeated PUT changed metadata: %+v, want %+v", repeated, after)
	}
	scalarOutcome(t, s.db, 1, "select count(*) from admin_audit_logs")
	const wantBefore = `{"enabled":true,"rules":[{"action":"PERMANENT","id":"credential_failed","name":"凭据失效","requestAction":"FAIL_FAST","statusCodes":[401]}],"updatedAt":123}`
	wantAfter := `{"enabled":false,"rules":[{"action":"PERMANENT","id":"credential_failed","name":"凭据失效","requestAction":"FAIL_FAST","statusCodes":[403]}],"updatedAt":` + strconv.FormatInt(after.UpdatedAt, 10) + "}"
	scalarOutcome(t, s.db, 1, `select count(*) from admin_audit_logs where actor='admin' and action='key_auto_disable_settings.update'
		and method='PUT' and path='/admin/api/key-auto-disable-settings' and status_code=200 and result='success'
		and request_id='key-settings-test' and source_ip='192.0.2.30' and error_code is null
		and details::jsonb=jsonb_build_object('before',$1::jsonb,'after',$2::jsonb)`, wantBefore, wantAfter)

	execOutcomeSQL(t, s.db, `alter table admin_audit_logs add constraint reject_settings_success
		check (action <> 'key_auto_disable_settings.update' or result <> 'success') not valid`)
	put(equivalent, "csrf", http.StatusServiceUnavailable)
	if retained := put(changed, "csrf", http.StatusOK); retained != after {
		t.Fatalf("failed audit changed settings: %+v, want %+v", retained, after)
	}
	scalarOutcome(t, s.db, 1, `select count(*) from admin_audit_logs where action='key_auto_disable_settings.update'
		and status_code=503 and result='failure' and error_code='storage_unavailable'`)

	put(changed, "bad-csrf", http.StatusForbidden)
	scalarOutcome(t, s.db, 1, "select count(*) from admin_audit_logs where status_code=403 and result='failure'")
}
