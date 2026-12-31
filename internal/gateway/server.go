// Package gateway serves the PrismLLM public protocols and the Vue administration API.
package gateway

import (
	"context"
	"database/sql"
	"encoding/base64"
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
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/client"
	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/detection"
	"github.com/EJCrystal/PrismLLM-Go/internal/durable"
	"github.com/EJCrystal/PrismLLM-Go/internal/health"
	"github.com/EJCrystal/PrismLLM-Go/internal/keypolicy"
	"github.com/EJCrystal/PrismLLM-Go/internal/metrics"
	"github.com/EJCrystal/PrismLLM-Go/internal/notification"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
	"github.com/EJCrystal/PrismLLM-Go/internal/upstream"
	"github.com/EJCrystal/PrismLLM-Go/internal/usage"
)

type fields = map[string]any

type Server struct {
	db                 *sql.DB
	ctx                context.Context
	trusted            []netip.Prefix
	transport          *http.Transport
	telemetry          *metrics.Registry
	sockets            *socketSessions
	channelQuotas      channelQuotaCache
	syncingModels      sync.Map
	stopping           atomic.Bool
	requests, failures atomic.Uint64

	vault         *credential.Vault
	admin         *admin.Service
	clients       *client.Service
	routing       *routing.Router
	logs          *requestlog.Service
	health        *health.Service
	usage         *usage.Service
	notifications *notification.Service
	detection     *detection.Service
	keyPolicy     *keypolicy.Service
	upstream      *upstream.Service
}

func New(db *sql.DB, key []byte) (*Server, error) {
	return newServer(context.Background(), db, key)
}

func newServer(ctx context.Context, db *sql.DB, key []byte) (*Server, error) {
	vault, err := credential.New(key)
	if err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = (&net.Dialer{Timeout: config.Milliseconds("CONNECT_TIMEOUT_MS", 30000), KeepAlive: 30 * time.Second}).DialContext
	transport.MaxIdleConnsPerHost = 64
	transport.Proxy = nil
	s := &Server{db: db, ctx: ctx, transport: transport, vault: vault, telemetry: metrics.New()}
	s.sockets, err = newSocketSessions(s.telemetry)
	if err != nil {
		return nil, err
	}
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
	s.routing = routing.New(db)
	s.admin = admin.New(ctx, db, s.sourceIP, s.routing)
	s.admin.SetMetrics(s.telemetry)
	s.admin.EnableAuditJournal(vault)
	s.clients = client.New(db, s.routing)
	s.logs = requestlog.New(ctx, db)
	s.health = health.New(db, s.logs)
	s.health.SetRouting(s.routing)
	s.usage = usage.New(db, vault, s.logs, s.admin.LogsChanged)
	s.usage.SetMetrics(s.telemetry)
	s.notifications = notification.New(db, vault, s.health.Recent)
	s.notifications.SetMetrics(s.telemetry)
	s.keyPolicy, err = keypolicy.New(db, vault)
	if err != nil {
		return nil, err
	}
	s.keyPolicy.SetMetrics(s.telemetry)
	s.health.SetAdmissionBlocks(s.upstreamAdmissionBlocks)
	s.registerRuntimeMetrics()
	s.upstream = upstream.New(db, transport)
	judgeClient, err := s.upstreamClient(ctx, "")
	if err != nil {
		return nil, err
	}
	s.detection = detection.New(ctx, db, s.checkModel, judgeClient)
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
	adminMux := http.NewServeMux()
	s.admin.Register(adminMux)
	adminMux.HandleFunc("GET /admin/api/readiness", s.adminReadiness)
	adminMux.HandleFunc("GET /admin/api/runtime-status", s.runtimeStatus)
	s.registerChannels(adminMux)
	s.clients.Register(adminMux)
	adminMux.HandleFunc("GET /admin/api/client-keys/{id}/route-preview", s.routePreview)
	adminMux.HandleFunc("GET /admin/api/responses-connections", s.responseConnections)
	adminMux.HandleFunc("DELETE /admin/api/responses-connections/{id}", s.disconnectResponse)
	s.routing.Register(adminMux)
	s.logs.Register(adminMux)
	s.health.Register(adminMux)
	s.notifications.Register(adminMux)
	s.detection.Register(adminMux)
	s.keyPolicy.Register(adminMux)
	s.upstream.Register(adminMux)
	adminMux.HandleFunc("GET /admin/api/model-prices/reference", s.priceReference)
	adminMux.HandleFunc("POST /admin/api/model-suggestions", s.modelSuggestions)
	adminMux.HandleFunc("GET /admin/api/upstream-model-sync-settings", s.syncSettings)
	adminMux.HandleFunc("PUT /admin/api/upstream-model-sync-settings", s.syncSettings)
	mux.Handle("/admin/api/", s.adminStorageGate(s.admin.Auth(adminMux)))
	dir := config.String("STATIC_DIR", "web/dist")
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
	mux.HandleFunc("GET /health/ready", s.healthReady)
	mux.Handle("GET /metrics", s.telemetry.Handler())
	s.registerProxy(mux)
	origins := strings.Split(os.Getenv("CORS_ORIGINS"), ",")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Request-Id", store.NewID())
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

func Run(ctx context.Context) error {
	if err := config.LoadDotEnv(); err != nil {
		return err
	}
	key, err := base64.StdEncoding.DecodeString(os.Getenv("GATEWAY_MASTER_KEY"))
	if err != nil || len(key) != 32 {
		return errors.New("GATEWAY_MASTER_KEY requires 32 bytes encoded as base64")
	}
	lock, err := durable.LockDirectory(durable.Directory())
	if err != nil {
		return err
	}
	defer lock.Close()
	db, err := store.Open(ctx, config.String("DATABASE_URL", "postgresql://localhost:5432/llm_gateway"), config.String("DATABASE_USER", "llm_gateway"), config.String("DATABASE_PASSWORD", "llm_gateway"))
	if err != nil {
		return err
	}
	defer db.Close()
	s, err := newServer(ctx, db, key)
	if err != nil {
		return err
	}
	if err := s.routing.RestoreCooldowns(ctx); err != nil {
		return fmt.Errorf("restore routing cooldowns: %w", err)
	}
	if err = s.admin.Bootstrap(ctx); err != nil {
		return err
	}
	if err := s.logs.MarkCompressionInterrupted(ctx); err != nil {
		return fmt.Errorf("restore request body compression state: %w", err)
	}
	s.checkReadiness(ctx)
	server := &http.Server{Addr: ":" + config.String("PORT", "8080"), Handler: s.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 120 * time.Second}
	listener, err := net.Listen("tcp", server.Addr)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- server.Serve(listener) }()
	// Keep the lock until the writers have stopped, including after HTTP drain.
	journalCtx, stopJournals := context.WithCancel(context.WithoutCancel(ctx))
	var journals sync.WaitGroup
	journals.Go(func() { s.usage.Run(journalCtx) })
	journals.Go(func() { s.keyPolicy.Run(journalCtx) })
	journals.Go(func() { s.admin.RunAuditJournal(journalCtx) })
	journals.Go(func() { s.routing.RunCooldownWrites(journalCtx) })
	defer func() {
		stopJournals()
		journals.Wait()
	}()
	go s.logs.ScheduleCleanup(ctx)
	go s.health.IndexHistorical(ctx)
	go s.routing.RunHistory(ctx)
	go s.runModelSync(ctx)
	go s.detection.Resume(ctx)
	go s.upstream.RunHeaderRefresh(ctx)
	go s.notifications.Run(ctx)
	log.Printf("PrismLLM-Go listening on %s", listener.Addr())
	select {
	case err = <-done:
		return err
	case <-ctx.Done():
	}
	s.stopping.Store(true)
	s.telemetry.SetDatabaseReady(false)
	drain, cancel := context.WithTimeout(context.Background(), config.Milliseconds("DRAIN_TIMEOUT_MS", 30000))
	defer cancel()
	if err = server.Shutdown(drain); err != nil {
		server.Close()
	}
	s.sockets.wait(drain)
	s.transport.CloseIdleConnections()
	return err
}
