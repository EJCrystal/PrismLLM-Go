package admin

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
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

func (s *Service) profile(w http.ResponseWriter, r *http.Request) {
	a := stateFrom(r)
	var avatar *string
	if r.Method == "PUT" {
		a.action = "account.avatar.update"
		var body struct{ AvatarDataURL *string }
		if !httpapi.Decode(w, r, &body) {
			return
		}
		avatar = body.AvatarDataURL
		if avatar != nil {
			mime, data, _ := strings.Cut(*avatar, ";base64,")
			b, err := base64.StdEncoding.DecodeString(data)
			if err != nil || len(b) > 512<<10 || !strings.HasPrefix(mime, "data:image/") || mime != "data:"+http.DetectContentType(b) {
				httpapi.Fail(w, 400, "invalid_avatar", "头像格式或大小无效")
				return
			}
		}
		if _, err := s.db.ExecContext(r.Context(), "update admin_users set avatar_data_url=$1 where username=$2", avatar, a.actor); err != nil {
			httpapi.DBError(w, err)
			return
		}
	} else if err := s.db.QueryRowContext(r.Context(), "select avatar_data_url from admin_users where username=$1", a.actor).Scan(&avatar); err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, 200, map[string]any{"username": a.actor, "avatarDataUrl": avatar})
}

func (s *Service) changePassword(w http.ResponseWriter, r *http.Request) {
	a := stateFrom(r)
	a.action = "account.password.update"
	var body struct{ CurrentPassword, NewPassword string }
	if !httpapi.Decode(w, r, &body) {
		return
	}
	n := utf8.RuneCountInString(body.NewPassword)
	if n < 8 || n > 128 || body.CurrentPassword == body.NewPassword {
		httpapi.Fail(w, 400, "invalid_password", "新密码须为 8 到 128 个字符且与当前密码不同")
		return
	}
	s.sessionsMu.Lock()
	defer s.sessionsMu.Unlock()
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer tx.Rollback()
	var encoded string
	if err = tx.QueryRowContext(ctx, "select password_hash from admin_users join admin_sessions using(username) where token_hash=$1 and expires_at>$2 for update", a.token, time.Now().UnixMilli()).Scan(&encoded); err != nil {
		httpapi.DBError(w, err)
		return
	}
	if !verifyPassword(body.CurrentPassword, encoded) {
		httpapi.Fail(w, 400, "invalid_current_password", "当前密码不正确")
		return
	}
	if _, err = tx.ExecContext(ctx, "update admin_users set password_hash=$1 where username=$2", passwordHash(body.NewPassword), a.actor); err == nil {
		_, err = tx.ExecContext(ctx, "delete from admin_sessions where username=$1", a.actor)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	setSessionCookies(w, "", "", -1)
	w.WriteHeader(204)
}
