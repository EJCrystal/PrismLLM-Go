package admin

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"errors"
	"net/http"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

type stateKey struct{}
type requestState struct {
	actor, action, token string
	details              any
	status               int
	skipAudit            bool
	auditCommitted       bool
	admin                *Service
}

func stateFrom(r *http.Request) *requestState {
	state, _ := r.Context().Value(stateKey{}).(*requestState)
	return state
}

// Auth verifies the session and protects writes with CSRF checks and auditing.
func (s *Service) Auth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		state := &requestState{status: http.StatusOK, action: "admin.write", admin: s}
		w := &auditWriter{ResponseWriter: out, state: state}
		r = r.WithContext(context.WithValue(r.Context(), stateKey{}, state))
		w.Header().Set("Cache-Control", "no-store")
		write := r.Method != "GET" && r.Method != "HEAD"
		if write {
			if mux, ok := next.(*http.ServeMux); ok {
				_, pattern := mux.Handler(r)
				state.action = auditAction(pattern, r.URL.Path)
			}
			defer s.recordAudit(r, w)
		}
		if r.URL.Path == "/admin/api/login" && r.Method == "POST" {
			state.action = "admin.login"
			next.ServeHTTP(w, r)
			return
		}
		cookie, err := r.Cookie("gw_session")
		if err != nil {
			httpapi.Fail(w, 401, "admin_session_missing", "管理面未登录")
			return
		}
		state.token = credential.Hash(cookie.Value)
		var csrf string
		err = s.db.QueryRowContext(r.Context(), "select username,csrf from admin_sessions where token_hash=$1 and expires_at>$2", state.token, time.Now().UnixMilli()).Scan(&state.actor, &csrf)
		if errors.Is(err, sql.ErrNoRows) {
			httpapi.Fail(w, 401, "admin_session_expired", "管理面会话已过期")
			return
		}
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		if write {
			token := r.Header.Get("X-CSRF-Token")
			if token == "" {
				httpapi.Fail(w, 403, "csrf_missing", "缺少 CSRF Token")
				return
			}
			if subtle.ConstantTimeCompare([]byte(token), []byte(csrf)) != 1 {
				httpapi.Fail(w, 403, "csrf_invalid", "CSRF Token 无效")
				return
			}
		}
		// Sample before querying. A concurrent mutation must not label old data with its new version.
		if r.Method == http.MethodGet {
			switch r.URL.Path {
			case "/admin/api/channels", "/admin/api/model-prices", "/admin/api/model-default-prices":
				w.Header().Set("X-Prism-Provider-Version", s.providerVersion(s.providers.Load()))
			}
		}
		next.ServeHTTP(w, r)
	})
}

func setSessionCookies(w http.ResponseWriter, token, csrf string, age int) {
	for k, v := range map[string]string{"gw_session": token, "gw_csrf": csrf} {
		http.SetCookie(w, &http.Cookie{Name: k, Value: v, Path: "/", MaxAge: age, Secure: config.Bool("COOKIE_SECURE", false), HttpOnly: k == "gw_session", SameSite: http.SameSiteStrictMode})
	}
}

func (s *Service) login(w http.ResponseWriter, r *http.Request) {
	var input struct{ Username, Password string }
	if !httpapi.Decode(w, r, &input) {
		return
	}
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	var encoded string
	var avatar *string
	err := s.db.QueryRowContext(r.Context(), "select password_hash,avatar_data_url from admin_users where username=$1", input.Username).Scan(&encoded, &avatar)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		httpapi.DBError(w, err)
		return
	}
	if !verifyPassword(input.Password, encoded) {
		httpapi.Fail(w, 401, "invalid_credentials", "用户名或密码错误")
		return
	}
	token, csrf := rand.Text()+rand.Text(), rand.Text()+rand.Text()
	const age = 43200
	now := time.Now().UnixMilli()
	_, err = s.db.ExecContext(r.Context(), `with expired as (delete from admin_sessions where expires_at <= $5)
		insert into admin_sessions(token_hash,username,csrf,expires_at,created_at) values($1,$2,$3,$4,$5)`, credential.Hash(token), input.Username, csrf, now+age*1000, now)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	stateFrom(r).actor = input.Username
	setSessionCookies(w, token, csrf, age)
	httpapi.JSON(w, 200, map[string]any{"username": input.Username, "avatarDataUrl": avatar})
}

func (s *Service) logout(w http.ResponseWriter, r *http.Request) {
	a := stateFrom(r)
	a.action = "admin.logout"
	if _, err := s.db.ExecContext(r.Context(), "delete from admin_sessions where token_hash=$1", a.token); err != nil {
		httpapi.DBError(w, err)
		return
	}
	setSessionCookies(w, "", "", -1)
	w.WriteHeader(204)
}
