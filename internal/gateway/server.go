// Package gateway serves the PrismLLM public protocols and the Vue administration API.
package gateway

import (
	"bufio"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/store"
	"github.com/jackc/pgx/v5/pgconn"
)

type Server struct {
	db                                  *sql.DB
	aead                                cipher.AEAD
	masterKey                           []byte
	detectionStartedAt                  int64
	headerRefresh                       atomic.Bool
	notifications                       notificationQueue
	maintenance                         usageMaintenance
	trusted                             []netip.Prefix
	transport                           *http.Transport
	channelQuotas                       channelQuotaCache
	syncingModels                       sync.Map
	dropped                             atomic.Uint64
	sessionsMu                          sync.Mutex
	routing                             routerState
	redactions                          comparisonStore
	stopping                            atomic.Bool
	requests, failures, providers, logs atomic.Uint64
	ctx                                 context.Context
}

func env(name, fallback string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return fallback
}
func envInt(name string, fallback int) int {
	v, err := strconv.Atoi(os.Getenv(name))
	if err != nil || v < 0 {
		return fallback
	}
	return v
}
func milliseconds(name string, fallback int) time.Duration {
	return time.Duration(envInt(name, fallback)) * time.Millisecond
}
func envBool(name string, fallback bool) bool {
	v, err := strconv.ParseBool(os.Getenv(name))
	if err != nil {
		return fallback
	}
	return v
}
func nowMS() int64 { return time.Now().UnixMilli() }
func newID() string {
	var b [16]byte
	rand.Read(b[:])
	b[6] = b[6]&15 | 64
	b[8] = b[8]&63 | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:])
}
func hashKey(value string) string { h := sha256.Sum256([]byte(value)); return hex.EncodeToString(h[:]) }
func (s *Server) seal(plain, aad string) (string, string, error) {
	nonce := make([]byte, s.aead.NonceSize())
	rand.Read(nonce)
	data := s.aead.Seal(nil, nonce, []byte(plain), []byte(aad))
	return base64.StdEncoding.EncodeToString(data), base64.StdEncoding.EncodeToString(nonce), nil
}
func (s *Server) open(encoded, nonce, aad string) (string, error) {
	n, err := base64.StdEncoding.DecodeString(nonce)
	if err != nil || len(n) != s.aead.NonceSize() {
		return "", errors.New("invalid credential nonce")
	}
	data, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	plain, err := s.aead.Open(nil, n, data, []byte(aad))
	return string(plain), err
}
func (s *Server) encrypt(plain string) (string, error) {
	data, n, err := s.seal(plain, "")
	return n + ":" + data, err
}
func (s *Server) decrypt(value string) (string, error) {
	nonce, data, _ := strings.Cut(value, ":")
	return s.open(data, nonce, "")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if status != 204 {
		_ = json.NewEncoder(w).Encode(v)
	}
}
func fail(w http.ResponseWriter, status int, code, message string) {
	w.Header().Set("X-Prism-Error-Code", code)
	writeJSON(w, status, map[string]any{"error": map[string]string{"message": message, "code": code}})
}
func dbError(w http.ResponseWriter, err error) {
	var postgres *pgconn.PgError
	switch {
	case errors.Is(err, sql.ErrNoRows):
		fail(w, 404, "not_found", "记录不存在")
	case errors.As(err, &postgres) && (postgres.Code == "23505" || postgres.Code == "23503"):
		fail(w, 409, "conflict", "配置冲突，请刷新后重试")
	default:
		if postgres != nil {
			log.Printf("database error: SQLSTATE %s, table %s", postgres.Code, postgres.TableName)
		} else {
			log.Printf("operation failed: %T", err)
		}
		fail(w, 503, "storage_unavailable", "存储操作失败")
	}
}
func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<20))
	if dec.Decode(v) != nil || dec.Decode(new(any)) != io.EOF {
		fail(w, 400, "invalid_json", "请求体必须为有效 JSON")
		return false
	}
	return true
}

func New(db *sql.DB, key []byte) (*Server, error) {
	if len(key) != 32 {
		return nil, errors.New("GATEWAY_MASTER_KEY must be a base64 encoded 32-byte key")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{Timeout: milliseconds("CONNECT_TIMEOUT_MS", 30000), KeepAlive: 30 * time.Second}).DialContext
	transport.MaxIdleConnsPerHost = 64
	transport.Proxy = nil
	s := &Server{db: db, aead: aead, masterKey: slices.Clone(key), transport: transport, ctx: context.Background()}
	s.routing.instance = newID()
	s.detectionStartedAt = nowMS()
	for _, v := range strings.Split(os.Getenv("TRUSTED_PROXY_CIDRS"), ",") {
		v = strings.TrimSpace(v)
		if v == "" {
			continue
		}
		prefix, err := netip.ParsePrefix(v)
		if err != nil {
			addr, e := netip.ParseAddr(v)
			if e != nil {
				return nil, fmt.Errorf("invalid TRUSTED_PROXY_CIDRS: %w", err)
			}
			prefix = netip.PrefixFrom(addr, addr.BitLen())
		}
		s.trusted = append(s.trusted, prefix)
	}
	return s, nil
}

func (s *Server) sourceIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return ""
	}
	ip = ip.Unmap()
	forwarded := envHeader(r, "X-Forwarded-For", "X-Real-IP")
	ips := strings.Split(forwarded, ",")
	for i := len(ips) - 1; i >= 0; i-- {
		if !slices.ContainsFunc(s.trusted, func(p netip.Prefix) bool { return p.Contains(ip) }) {
			break
		}
		next, err := netip.ParseAddr(strings.TrimSpace(ips[i]))
		if err != nil {
			break
		}
		ip = next.Unmap()
	}
	return ip.String()
}
func envHeader(r *http.Request, keys ...string) string {
	for _, k := range keys {
		if v := r.Header.Get(k); v != "" {
			return v
		}
	}
	return ""
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	admin := http.NewServeMux()
	s.registerAccount(admin)
	s.registerChannels(admin)
	s.registerUsage(admin)
	s.registerRouting(admin)
	s.registerSettings(admin)
	s.registerRedaction(admin)
	s.registerNotifications(admin)
	s.registerDetection(admin)
	mux.Handle("/admin/api/", s.adminAuth(admin))
	dir := env("STATIC_DIR", "web/dist")
	mux.HandleFunc("/admin/", func(w http.ResponseWriter, r *http.Request) {
		relative := strings.TrimPrefix(r.URL.Path, "/admin/")
		if relative == "" || filepath.Ext(relative) == "" {
			relative = "index.html"
		}
		if !filepath.IsLocal(relative) {
			http.NotFound(w, r)
			return
		}
		http.ServeFile(w, r, filepath.Join(dir, relative))
	})
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, "/admin/", http.StatusFound) })
	mux.HandleFunc("GET /health/live", func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })
	mux.HandleFunc("GET /health/ready", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if s.stopping.Load() || s.db.PingContext(ctx) != nil {
			http.Error(w, "unavailable", 503)
			return
		}
		io.WriteString(w, "ok")
	})
	mux.HandleFunc("GET /metrics", s.metrics)
	s.registerProxy(mux)
	origins := strings.Split(os.Getenv("CORS_ORIGINS"), ",")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Request-Id", newID())
		if origin := r.Header.Get("Origin"); origin != "" && slices.ContainsFunc(origins, func(o string) bool { return strings.TrimSpace(o) == origin }) {
			h := w.Header()
			h.Set("Access-Control-Allow-Origin", origin)
			h.Add("Vary", "Origin")
			h.Set("Access-Control-Allow-Credentials", "true")
			h.Set("Access-Control-Allow-Methods", "GET, POST, PUT, DELETE, OPTIONS")
			h.Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Api-Key, X-Goog-Api-Key, X-CSRF-Token, Anthropic-Version, Anthropic-Beta, traceparent, X-Prompt-Cache-Key, X-Codex-Turn-State")
			h.Set("Access-Control-Expose-Headers", "X-Request-Id, traceparent, X-Trace-Id, X-Prism-Error-Code, Retry-After, X-Codex-Turn-State, X-Reasoning-Included")
			if r.Method == http.MethodOptions {
				w.WriteHeader(http.StatusOK)
				return
			}
		}
		mux.ServeHTTP(w, r)
	})
}

func loadDotEnv() error {
	f, err := os.Open(".env")
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(strings.TrimPrefix(k, "export "))
		v = strings.TrimSpace(v)
		if _, set := os.LookupEnv(k); set {
			continue
		}
		if len(v) >= 2 && (v[0] == '\'' || v[0] == '"') && v[0] == v[len(v)-1] {
			v = v[1 : len(v)-1]
		}
		if err := os.Setenv(k, v); err != nil {
			return err
		}
	}
	return scanner.Err()
}

func Run(ctx context.Context) error {
	if err := loadDotEnv(); err != nil {
		return err
	}
	key, err := base64.StdEncoding.DecodeString(os.Getenv("GATEWAY_MASTER_KEY"))
	if err != nil || len(key) != 32 {
		return errors.New("GATEWAY_MASTER_KEY requires 32 bytes encoded as base64")
	}
	db, err := store.Open(ctx, env("DATABASE_URL", "postgresql://localhost:5432/llm_gateway"), env("DATABASE_USER", "llm_gateway"), env("DATABASE_PASSWORD", "llm_gateway"))
	if err != nil {
		return err
	}
	defer db.Close()
	s, err := New(db, key)
	if err != nil {
		return err
	}
	s.ctx = ctx
	if err = s.bootstrap(ctx); err != nil {
		return err
	}
	server := &http.Server{Addr: ":" + env("PORT", "8080"), Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	go s.runUsage(ctx)
	go s.runHistory(ctx)
	go s.runModelSync(ctx)
	go s.runHeaderRefresh(ctx)
	go s.runNotifications(ctx)
	log.Printf("PrismLLM-Go listening on %s", listener.Addr())
	select {
	case err = <-done:
		return err
	case <-ctx.Done():
	}
	s.stopping.Store(true)
	drain, cancel := context.WithTimeout(context.Background(), milliseconds("DRAIN_TIMEOUT_MS", 30000))
	defer cancel()
	if err = server.Shutdown(drain); err != nil {
		server.Close()
	}
	s.transport.CloseIdleConnections()
	return err
}
