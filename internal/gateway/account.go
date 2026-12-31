package gateway

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

func passwordHash(password string) string {
	salt := make([]byte, 16)
	rand.Read(salt)
	digest := argon2.IDKey([]byte(password), salt, 3, 65536, 1, 32)
	return "argon2id$v=19$m=65536,t=3,p=1$" + base64.StdEncoding.EncodeToString(salt) + "$" + base64.StdEncoding.EncodeToString(digest)
}
func verifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 5 || parts[0] != "argon2id" || parts[1] != "v=19" {
		return false
	}
	var memory, iterations uint32
	var parallel uint8
	if _, err := fmt.Sscanf(parts[2], "m=%d,t=%d,p=%d", &memory, &iterations, &parallel); err != nil || memory > 262144 || parallel < 1 || iterations < 1 || iterations > 20 {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	digest, err := base64.StdEncoding.DecodeString(parts[4])
	if err != nil || len(digest) != 32 {
		return false
	}
	result := argon2.IDKey([]byte(password), salt, iterations, memory, parallel, 32)
	return subtle.ConstantTimeCompare(digest, result) == 1
}
func (s *Server) bootstrap(ctx context.Context) error {
	var exists bool
	if err := s.db.QueryRowContext(ctx, "select exists(select 1 from admin_users)").Scan(&exists); err != nil || exists {
		return err
	}
	password := env("ADMIN_PASSWORD", "")
	if strings.TrimSpace(password) == "" {
		return errors.New("set ADMIN_PASSWORD before first startup")
	}
	_, err := s.db.ExecContext(ctx, "insert into admin_users(id,username,password_hash,created_at) values($1,$2,$3,$4) on conflict(username) do nothing", newID(), env("ADMIN_USERNAME", "admin"), passwordHash(password), nowMS())
	return err
}

type adminKey struct{}
type adminState struct {
	actor, action, token string
	details              any
	status               int
}

func account(r *http.Request) *adminState { return r.Context().Value(adminKey{}).(*adminState) }

type adminWriter struct {
	http.ResponseWriter
	state *adminState
}

func (w *adminWriter) WriteHeader(status int) {
	w.state.status = status
	w.ResponseWriter.WriteHeader(status)
}
func (w *adminWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
func (w *adminWriter) Flush()                      { _ = http.NewResponseController(w.ResponseWriter).Flush() }

func (s *Server) audit(r *http.Request, action, targetType, targetID string, details any) {
	state, _ := r.Context().Value(adminKey{}).(*adminState)
	if state == nil {
		return
	}
	state.action = action
	if details == nil && targetID != "" {
		details = map[string]string{targetType + "Id": targetID}
	}
	state.details = details
}
func (s *Server) recordAudit(r *http.Request, w *adminWriter) {
	a := w.state
	result := "success"
	if a.status >= 400 {
		result = "failure"
	} else if a.actor != "" {
		s.providers.Add(1)
	}
	var details *string
	if a.details != nil {
		data, err := json.Marshal(a.details)
		if err == nil {
			v := string(data)
			details = &v
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, `insert into admin_audit_logs(actor,action,method,path,status_code,result,request_id,source_ip,error_code,created_at,details)
        values(nullif($1,''),$2,$3,left($4,500),$5,$6,$7,$8,nullif($9,''),$10,$11)`, a.actor, a.action, r.Method, r.URL.Path, a.status, result, w.Header().Get("X-Request-Id"), s.sourceIP(r), w.Header().Get("X-Prism-Error-Code"), nowMS(), details)
	if err != nil {
		log.Printf("audit failed for %s: %T", a.action, err)
	}
}
func (s *Server) adminAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(out http.ResponseWriter, r *http.Request) {
		state := &adminState{status: 200, action: "admin.write"}
		w := &adminWriter{out, state}
		r = r.WithContext(context.WithValue(r.Context(), adminKey{}, state))
		w.Header().Set("Cache-Control", "no-store")
		write := r.Method != "GET" && r.Method != "HEAD"
		if write {
			defer s.recordAudit(r, w)
		}
		if r.URL.Path == "/admin/api/login" && r.Method == "POST" {
			state.action = "admin.login"
			next.ServeHTTP(w, r)
			return
		}
		cookie, err := r.Cookie("gw_session")
		if err != nil {
			fail(w, 401, "admin_session_missing", "管理面未登录")
			return
		}
		state.token = hashKey(cookie.Value)
		var csrf string
		err = s.db.QueryRowContext(r.Context(), "select username,csrf from admin_sessions where token_hash=$1 and expires_at>$2", state.token, nowMS()).Scan(&state.actor, &csrf)
		if errors.Is(err, sql.ErrNoRows) {
			fail(w, 401, "admin_session_expired", "管理面会话已过期")
			return
		}
		if err != nil {
			dbError(w, err)
			return
		}
		if write {
			token := r.Header.Get("X-CSRF-Token")
			if token == "" {
				fail(w, 403, "csrf_missing", "缺少 CSRF Token")
				return
			}
			if subtle.ConstantTimeCompare([]byte(token), []byte(csrf)) != 1 {
				fail(w, 403, "csrf_invalid", "CSRF Token 无效")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
func (s *Server) registerAccount(m *http.ServeMux) {
	m.HandleFunc("POST /admin/api/login", s.login)
	m.HandleFunc("POST /admin/api/logout", func(w http.ResponseWriter, r *http.Request) {
		a := account(r)
		a.action = "admin.logout"
		if _, err := s.db.ExecContext(r.Context(), "delete from admin_sessions where token_hash=$1", a.token); err != nil {
			dbError(w, err)
			return
		}
		cookies(w, "", "", -1)
		w.WriteHeader(204)
	})
	m.HandleFunc("GET /admin/api/me", s.profile)
	m.HandleFunc("PUT /admin/api/account/avatar", s.profile)
	m.HandleFunc("PUT /admin/api/account/password", s.changePassword)
	m.HandleFunc("GET /admin/api/audit-logs", s.auditLogs)
	m.HandleFunc("GET /admin/api/events", s.events)
}
func cookies(w http.ResponseWriter, token, csrf string, age int) {
	for k, v := range map[string]string{"gw_session": token, "gw_csrf": csrf} {
		http.SetCookie(w, &http.Cookie{Name: k, Value: v, Path: "/", MaxAge: age, Secure: envBool("COOKIE_SECURE", false), HttpOnly: k == "gw_session", SameSite: http.SameSiteStrictMode})
	}
}
func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	var input struct{ Username, Password string }
	if !decode(w, r, &input) {
		return
	}
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	var encoded string
	var avatar *string
	err := s.db.QueryRowContext(r.Context(), "select password_hash,avatar_data_url from admin_users where username=$1", input.Username).Scan(&encoded, &avatar)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		dbError(w, err)
		return
	}
	if !verifyPassword(input.Password, encoded) {
		fail(w, 401, "invalid_credentials", "用户名或密码错误")
		return
	}
	token, csrf := rand.Text()+rand.Text(), rand.Text()+rand.Text()
	const age = 43200
	_, err = s.db.ExecContext(r.Context(), "insert into admin_sessions(token_hash,username,csrf,expires_at,created_at) values($1,$2,$3,$4,$5)", hashKey(token), input.Username, csrf, nowMS()+age*1000, nowMS())
	if err != nil {
		dbError(w, err)
		return
	}
	account(r).actor = input.Username
	cookies(w, token, csrf, age)
	writeJSON(w, 200, map[string]any{"username": input.Username, "avatarDataUrl": avatar})
}
func (s *Server) profile(w http.ResponseWriter, r *http.Request) {
	a := account(r)
	var avatar *string
	if r.Method == "PUT" {
		a.action = "account.avatar.update"
		var body struct{ AvatarDataURL *string }
		if !decode(w, r, &body) {
			return
		}
		avatar = body.AvatarDataURL
		if avatar != nil {
			mime, data, _ := strings.Cut(*avatar, ";base64,")
			b, err := base64.StdEncoding.DecodeString(data)
			if err != nil || len(b) > 512<<10 || !strings.HasPrefix(mime, "data:image/") || mime != "data:"+http.DetectContentType(b) {
				fail(w, 400, "invalid_avatar", "头像格式或大小无效")
				return
			}
		}
		if _, err := s.db.ExecContext(r.Context(), "update admin_users set avatar_data_url=$1 where username=$2", avatar, a.actor); err != nil {
			dbError(w, err)
			return
		}
	} else if err := s.db.QueryRowContext(r.Context(), "select avatar_data_url from admin_users where username=$1", a.actor).Scan(&avatar); err != nil {
		dbError(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"username": a.actor, "avatarDataUrl": avatar})
}
func (s *Server) changePassword(w http.ResponseWriter, r *http.Request) {
	a := account(r)
	a.action = "account.password.update"
	var body struct{ CurrentPassword, NewPassword string }
	if !decode(w, r, &body) {
		return
	}
	n := utf8.RuneCountInString(body.NewPassword)
	if n < 8 || n > 128 || body.CurrentPassword == body.NewPassword {
		fail(w, 400, "invalid_password", "新密码须为 8 到 128 个字符且与当前密码不同")
		return
	}
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		dbError(w, err)
		return
	}
	defer tx.Rollback()
	var encoded string
	if err = tx.QueryRowContext(ctx, "select password_hash from admin_users join admin_sessions using(username) where token_hash=$1 and expires_at>$2 for update", a.token, nowMS()).Scan(&encoded); err != nil {
		dbError(w, err)
		return
	}
	if !verifyPassword(body.CurrentPassword, encoded) {
		fail(w, 400, "invalid_current_password", "当前密码不正确")
		return
	}
	if _, err = tx.ExecContext(ctx, "update admin_users set password_hash=$1 where username=$2", passwordHash(body.NewPassword), a.actor); err == nil {
		_, err = tx.ExecContext(ctx, "delete from admin_sessions where username=$1", a.actor)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		dbError(w, err)
		return
	}
	cookies(w, "", "", -1)
	w.WriteHeader(204)
}
func (s *Server) auditLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit < 1 || limit > 500 {
		limit = 100
	}
	nums := make([]int64, 3)
	for i, k := range []string{"beforeId", "from", "to"} {
		if q.Get(k) != "" {
			v, err := strconv.ParseInt(q.Get(k), 10, 64)
			if err != nil {
				fail(w, 400, "invalid_audit_time_range", "查询范围无效")
				return
			}
			nums[i] = v
		}
	}
	if nums[2] > 0 && nums[1] >= nums[2] {
		fail(w, 400, "invalid_audit_time_range", "查询范围无效")
		return
	}
	rows, err := s.db.QueryContext(r.Context(), `select json_build_object('id',id,'actor',actor,'action',action,'method',method,'path',path,'statusCode',status_code,'result',result,'requestId',request_id,'sourceIp',source_ip,'errorCode',error_code,'createdAt',created_at,'details',details::json) from admin_audit_logs
      where ($1::bigint=0 or id<$1) and created_at>=$2 and ($3::bigint=0 or created_at<$3) and ($4='' or actor=$4) and ($5='' or action=$5) and ($6='' or result=$6) order by id desc limit $7`, nums[0], nums[1], nums[2], q.Get("actor"), q.Get("action"), q.Get("result"), limit)
	jsonRows(w, rows, err)
}
func jsonRows(w http.ResponseWriter, rows *sql.Rows, err error) {
	if err != nil {
		dbError(w, err)
		return
	}
	defer rows.Close()
	out := []json.RawMessage{}
	for rows.Next() {
		var item json.RawMessage
		if err = rows.Scan(&item); err != nil {
			dbError(w, err)
			return
		}
		out = append(out, item)
	}
	if err = rows.Err(); err != nil {
		dbError(w, err)
		return
	}
	writeJSON(w, 200, out)
}
func (s *Server) events(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	emit := func(event string, data any) {
		raw, _ := json.Marshal(data)
		fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, raw)
		http.NewResponseController(w).Flush()
	}
	empty := struct{}{}
	emit("ready", empty)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	providers, logs := s.providers.Load(), s.logs.Load()
	var occupancy uint64
	for i := 0; ; i++ {
		select {
		case <-r.Context().Done():
			return
		case <-s.ctx.Done():
			return
		case <-ticker.C:
		}
		var valid bool
		err := s.db.QueryRowContext(r.Context(), "select exists(select 1 from admin_sessions where token_hash=$1 and expires_at>$2)", account(r).token, nowMS()).Scan(&valid)
		if err != nil || !valid {
			emit("session-expired", empty)
			return
		}
		if v := s.providers.Load(); v != providers {
			emit("providers", empty)
			providers = v
		}
		if v := s.logs.Load(); v != logs {
			emit("request-logs", empty)
			logs = v
		}
		if v := s.routing.changes.Load(); i == 0 || v != occupancy {
			emit("occupancy", s.occupancy())
			occupancy = v
		}
		if i%10 == 9 {
			emit("heartbeat", empty)
		}
	}
}
