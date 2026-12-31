package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

type egressRequest struct {
	ID, Name, URL, Password string
	Username                *string
	ExpectedRevision        *int64
	ClearAuthentication     bool
}

type egressProxy struct {
	channel.EgressProxy
	ciphertext, nonce, aad, origin string
}

func invalidProxy(message string) error {
	return channel.Issue{Status: 400, Code: "invalid_channel_proxy", Message: message}
}

func parseProxyURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || len(raw) > 500 || (u.Scheme != "http" && u.Scheme != "socks5") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, invalidProxy("出口代理地址必须为 http://主机:端口 或 socks5://主机:端口，不能包含账号、密码、路径或参数")
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return nil, invalidProxy("出口代理端口无效")
		}
	} else if u.Scheme == "socks5" {
		u.Host = net.JoinHostPort(u.Hostname(), "1080")
	} else {
		u.Host = net.JoinHostPort(u.Hostname(), "80")
	}
	return u, nil
}

const egressSelect = `SELECT id,name,url,username,password_ciphertext,password_nonce,password_aad_id,revision,coalesce(origin_channel_id,'') FROM channel_egress_proxies WHERE id=$1`

func scanEgress(row store.Scanner) (egressProxy, error) {
	var p egressProxy
	err := row.Scan(&p.ID, &p.Name, &p.URL, &p.Username, &p.ciphertext, &p.nonce, &p.aad, &p.Revision, &p.origin)
	p.Bindings = json.RawMessage("[]")
	p.PasswordSet = p.ciphertext != ""
	if errors.Is(err, sql.ErrNoRows) {
		return p, channel.Issue{Status: 404, Code: "egress_proxy_not_found", Message: "出口代理不存在"}
	}
	return p, err
}

func (s *Server) proxyURL(ctx context.Context, id string) (*url.URL, error) {
	if id == "" {
		return nil, nil
	}
	p, err := scanEgress(s.db.QueryRowContext(ctx, egressSelect, id))
	if err != nil {
		return nil, err
	}
	u, err := parseProxyURL(p.URL)
	if err != nil {
		return nil, err
	}
	if p.Username != nil {
		pass, err := s.vault.Open(p.ciphertext, p.nonce, "channel-egress-proxy:"+p.aad)
		if err != nil {
			return nil, invalidProxy("出口代理认证凭据无法解密，请重新保存密码")
		}
		u.User = url.UserPassword(*p.Username, pass)
	}
	return u, nil
}

func (s *Server) egressPool(ctx context.Context, bindings bool) ([]egressProxy, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT p.id,p.name,p.url,p.username,p.password_ciphertext<>'',p.revision,coalesce(p.origin_channel_id,''),
        coalesce((SELECT json_agg(json_build_object('channelId',c.id,'channelName',c.name,'keyId',k.id,'keyName',k.name,'state',k.state)
            ORDER BY c.name,k.name) FROM channel_keys k JOIN channels c ON c.id=k.channel_id WHERE $1 AND k.egress_proxy_id=p.id),'[]')
        FROM channel_egress_proxies p ORDER BY p.name,p.id`, bindings)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []egressProxy{}
	for rows.Next() {
		var p egressProxy
		if err := rows.Scan(&p.ID, &p.Name, &p.URL, &p.Username, &p.PasswordSet, &p.Revision, &p.origin, &p.Bindings); err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *Server) listEgress(w http.ResponseWriter, r *http.Request) {
	result, err := s.egressPool(r.Context(), r.URL.Query().Get("bindings") == "true")
	if channel.WriteError(w, err) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	httpapi.JSON(w, 200, result)
}

func (s *Server) saveEgress(w http.ResponseWriter, r *http.Request) {
	var req egressRequest
	if !httpapi.Decode(w, r, &req) {
		return
	}
	ctx := r.Context()
	tx, err := s.db.BeginTx(ctx, nil)
	if channel.WriteError(w, err) {
		return
	}
	defer tx.Rollback()
	status := 201
	old := egressProxy{}
	if id := r.PathValue("id"); id != "" {
		if req.ID != "" && req.ID != id {
			httpapi.Fail(w, 400, "invalid_channel_proxy", "出口代理 ID 不一致")
			return
		}
		req.ID = id
		old, err = scanEgress(tx.QueryRowContext(ctx, egressSelect+" FOR UPDATE", id))
		if channel.WriteError(w, err) {
			return
		}
		if req.ExpectedRevision == nil || *req.ExpectedRevision != old.Revision {
			httpapi.Fail(w, 409, "egress_proxy_conflict", "出口代理已变更，请刷新后再编辑")
			return
		}
		status = 200
	} else {
		req.ID = store.NewID()
	}
	p, err := s.writeEgress(ctx, tx, req, old, "")
	if channel.WriteError(w, err) || channel.WriteError(w, tx.Commit()) {
		return
	}
	httpapi.JSON(w, status, p)
}

func (s *Server) writeEgress(ctx context.Context, tx *sql.Tx, req egressRequest, old egressProxy, origin string) (egressProxy, error) {
	u, err := parseProxyURL(req.URL)
	if err != nil {
		return old, err
	}
	if !httpapi.ValidName(req.Name) {
		return old, invalidProxy("出口代理名称长度必须为 1 至 100 个字符")
	}
	p := egressProxy{
		EgressProxy: channel.EgressProxy{ID: req.ID, Name: req.Name, URL: req.URL, Username: req.Username, Bindings: json.RawMessage("[]")},
		aad:         req.ID,
	}
	if req.ClearAuthentication {
		if req.Password != "" || req.Username != nil && *req.Username != "" {
			return old, invalidProxy("不能同时填写和清除代理认证信息")
		}
		p.Username = nil
	} else if old.PasswordSet || req.Password != "" || req.Username != nil {
		if p.Username == nil {
			p.Username = old.Username
		}
		if p.Username == nil || strings.TrimSpace(*p.Username) == "" || len(*p.Username) > 255 || strings.IndexFunc(*p.Username, unicode.IsControl) >= 0 || u.Scheme == "http" && strings.Contains(*p.Username, ":") {
			return old, invalidProxy("出口代理账号无效")
		}
		if req.Password == "" {
			previous, err := parseProxyURL(old.URL)
			if !old.PasswordSet || err != nil || u.Scheme != previous.Scheme || !strings.EqualFold(u.Host, previous.Host) {
				return old, invalidProxy("请填写代理密码或清除认证信息")
			}
			p.ciphertext, p.nonce, p.aad = old.ciphertext, old.nonce, old.aad
		} else {
			if len(req.Password) > 255 || strings.IndexFunc(req.Password, unicode.IsControl) >= 0 {
				return old, invalidProxy("出口代理密码无效")
			}
			p.ciphertext, p.nonce, err = s.vault.Seal(req.Password, "channel-egress-proxy:"+req.ID)
			if err != nil {
				return old, err
			}
		}
		p.PasswordSet = true
	}
	if old.ID == "" {
		_, err = tx.ExecContext(ctx, `INSERT INTO channel_egress_proxies(id,name,url,username,password_ciphertext,password_nonce,password_aad_id,origin_channel_id)
            VALUES($1,$2,$3,$4,$5,$6,$7,nullif($8,''))`, p.ID, p.Name, p.URL, p.Username, p.ciphertext, p.nonce, p.aad, origin)
	} else {
		if origin != "" {
			if p.Name == old.Name && p.URL == old.URL && p.ciphertext == old.ciphertext && usernamesEqual(p.Username, old.Username) {
				return old, nil
			}
			var shared bool
			err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT FROM channel_keys WHERE egress_proxy_id=$1 AND channel_id<>$2)", p.ID, origin).Scan(&shared)
			if err != nil {
				return old, err
			}
			if shared || old.origin != origin || req.ExpectedRevision != nil && *req.ExpectedRevision != old.Revision {
				return old, invalidProxy("共享代理请在系统配置的出口代理池中修改")
			}
		}
		p.Revision = old.Revision + 1
		_, err = tx.ExecContext(ctx, `UPDATE channel_egress_proxies SET name=$2,url=$3,username=$4,password_ciphertext=$5,password_nonce=$6,
            password_aad_id=$7,origin_channel_id=nullif($8,''),revision=$9 WHERE id=$1`, p.ID, p.Name, p.URL, p.Username, p.ciphertext, p.nonce, p.aad, origin, p.Revision)
	}
	return p, err
}

func usernamesEqual(a, b *string) bool { return a == b || a != nil && b != nil && *a == *b }

var proxyIDPattern = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,36}$`)

// Import inline proxies from older consoles into the shared pool. A colliding
// ID on a newly created channel must never retarget another channel's keys.
func (s *Server) importEgress(ctx context.Context, tx *sql.Tx, channelID string, proxies []egressRequest, keys []channelKeyRequest, creating bool) (bool, error) {
	imported := map[string]string{}
	names := map[string]bool{}
	ids := []string{}
	changed := false
	for _, req := range proxies {
		original := req.ID
		if original == "" || len(original) > 36 || len(proxies) > 100 || imported[original] != "" || names[req.Name] {
			return false, invalidProxy("出口代理 ID 或名称无效或重复")
		}
		names[req.Name] = true
		old, err := scanEgress(tx.QueryRowContext(ctx, egressSelect+" FOR UPDATE", original))
		var issue channel.Issue
		if err != nil && (!errors.As(err, &issue) || issue.Status != 404) {
			return false, err
		}
		if creating && old.ID != "" || !proxyIDPattern.MatchString(original) {
			req.ID = store.NewID()
			old = egressProxy{}
		}
		proxy, err := s.writeEgress(ctx, tx, req, old, channelID)
		if err != nil {
			return false, err
		}
		changed = changed || old.ID == "" || proxy.Revision != old.Revision
		imported[original] = req.ID
		ids = append(ids, req.ID)
	}
	for i, k := range keys {
		if k.EgressProxyID == "" {
			continue
		}
		id, ok := imported[k.EgressProxyID]
		if !ok {
			return false, invalidProxy("密钥绑定的出口代理不存在于当前渠道")
		}
		keys[i].EgressProxyID = id
	}
	result, err := tx.ExecContext(ctx, "UPDATE channel_egress_proxies SET origin_channel_id=NULL WHERE origin_channel_id=$1 AND NOT(id=ANY($2::varchar[]))", channelID, ids)
	if err != nil {
		return false, err
	}
	detached, err := result.RowsAffected()
	return changed || detached > 0, err
}

func (s *Server) deleteEgress(w http.ResponseWriter, r *http.Request) {
	result, err := s.db.ExecContext(r.Context(), "DELETE FROM channel_egress_proxies WHERE id=$1", r.PathValue("id"))
	if channel.WriteError(w, err) {
		return
	}
	if n, _ := result.RowsAffected(); n == 0 {
		httpapi.Fail(w, 404, "egress_proxy_not_found", "出口代理不存在")
		return
	}
	w.WriteHeader(204)
}

func (s *Server) testEgress(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	client, err := s.upstreamClient(ctx, r.PathValue("id"))
	if channel.WriteError(w, err) {
		return
	}
	defer client.CloseIdleConnections()
	req, _ := http.NewRequestWithContext(ctx, http.MethodHead, "https://example.com/", nil)
	res, err := client.Do(req)
	if err == nil {
		res.Body.Close()
		if res.StatusCode >= 200 && res.StatusCode < 400 {
			w.WriteHeader(204)
			return
		}
	}
	httpapi.Fail(w, 502, "proxy_test_failed", "代理未能访问 example.com，请检查网络与认证设置")
}
