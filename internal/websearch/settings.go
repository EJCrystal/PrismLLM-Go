// Package websearch manages provider settings and issues web search queries.
package websearch

import (
	"context"
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

type fields = map[string]any

type Service struct {
	db    *sql.DB
	vault *credential.Vault
}

func New(db *sql.DB, vault *credential.Vault) *Service {
	return &Service{db: db, vault: vault}
}

func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin/api/web-search-settings", s.settings)
	mux.HandleFunc("PUT /admin/api/web-search-settings", s.settings)
}

type Config struct {
	Enabled                                        bool
	Provider, APIKey, BaseURL                      string
	MaxResults, TimeoutMs, MaxRounds, MaxPageChars int
	source, keySource, urlSource                   string
	unreadable                                     bool
	updated                                        int64
}

func (c *Config) resolveDefaults() {
	c.keySource, c.urlSource = "settings", "settings"
	provider := strings.ToLower(config.String("WEB_SEARCH_PROVIDER", "tavily"))
	if c.APIKey == "" {
		c.keySource = "none"
		if provider == c.Provider && config.String("WEB_SEARCH_API_KEY", "") != "" {
			c.keySource = "environment"
			c.APIKey = strings.TrimSpace(config.String("WEB_SEARCH_API_KEY", ""))
		}
	}
	if c.BaseURL == "" {
		c.urlSource = "none"
		if provider == c.Provider && config.String("WEB_SEARCH_BASE_URL", "") != "" {
			c.urlSource = "environment"
			c.BaseURL = strings.TrimSpace(config.String("WEB_SEARCH_BASE_URL", ""))
		}
	}
}

func (s *Service) Config(ctx context.Context) (Config, error) {
	var c Config
	var ciphertext, nonce string
	err := s.db.QueryRowContext(ctx, `select enabled,provider,api_key_ciphertext,api_key_nonce,coalesce(base_url,''),max_results,timeout_ms,max_rounds,max_page_chars,updated_at from web_search_settings where id=1`).Scan(
		&c.Enabled, &c.Provider, &ciphertext, &nonce, &c.BaseURL, &c.MaxResults, &c.TimeoutMs, &c.MaxRounds, &c.MaxPageChars, &c.updated)
	if errors.Is(err, sql.ErrNoRows) {
		c = Config{Provider: strings.ToLower(config.String("WEB_SEARCH_PROVIDER", "tavily")), MaxResults: config.Int("WEB_SEARCH_MAX_RESULTS", 6), TimeoutMs: config.Int("WEB_SEARCH_TIMEOUT_MS", 15000), MaxRounds: config.Int("WEB_SEARCH_MAX_ROUNDS", 6), MaxPageChars: config.Int("WEB_SEARCH_MAX_PAGE_CHARS", 1500), source: "environment"}
		c.resolveDefaults()
		c.Enabled = config.Bool("WEB_SEARCH_ENABLED", c.APIKey != "" || c.Provider == "searxng" && c.BaseURL != "")
	} else if err != nil {
		return c, err
	} else {
		c.source = "settings"
		if ciphertext != "" {
			c.APIKey, err = s.vault.Open(ciphertext, nonce, "")
			c.unreadable = err != nil
		}
		c.resolveDefaults()
	}
	if !c.valid() {
		c.Enabled = false
	}
	return c, nil
}

// Available reports whether the configured provider can serve a query.
func (c Config) Available() bool {
	return c.Enabled && !c.unreadable
}

func (c Config) valid() bool {
	if !slices.Contains([]string{"tavily", "brave", "exa", "deepseek", "searxng"}, c.Provider) || c.MaxResults < 1 || c.MaxResults > 20 || c.TimeoutMs < 1000 || c.TimeoutMs > 120000 || c.MaxRounds < 1 || c.MaxRounds > 10 || c.MaxPageChars < 100 || c.MaxPageChars > 10000 {
		return false
	}
	if c.Enabled && (c.Provider == "searxng" && c.BaseURL == "" || c.Provider != "searxng" && c.APIKey == "") {
		return false
	}
	if c.BaseURL == "" {
		return true
	}
	u, err := url.Parse(c.BaseURL)
	if err != nil || len(c.BaseURL) > 500 || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && (!c.Enabled || c.Provider == "searxng" || slices.Contains([]string{"127.0.0.1", "::1", "localhost"}, strings.ToLower(u.Hostname())))
}

func (s *Service) settings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	current, err := s.Config(ctx)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	if r.Method == http.MethodPut {
		var req struct {
			Config
			ClearAPIKey bool
		}
		req.MaxResults, req.TimeoutMs, req.MaxRounds, req.MaxPageChars = 6, 15000, 6, 1500
		if !httpapi.Decode(w, r, &req) {
			return
		}
		req.Provider = strings.ToLower(strings.TrimSpace(req.Provider))
		req.APIKey = strings.TrimSpace(req.APIKey)
		req.BaseURL = strings.TrimSpace(req.BaseURL)
		preserve := !req.ClearAPIKey && req.APIKey == "" && current.Provider == req.Provider
		if req.ClearAPIKey {
			req.APIKey = ""
		}
		resolved := req.Config
		if preserve {
			resolved.APIKey = current.APIKey
		}
		resolved.resolveDefaults()
		if !resolved.valid() {
			httpapi.Fail(w, 400, "invalid_web_search_settings", "请检查搜索服务、密钥、地址和限额设置")
			return
		}
		var ciphertext, nonce string
		if req.APIKey != "" {
			ciphertext, nonce, err = s.vault.Seal(req.APIKey, "")
			if err != nil {
				httpapi.DBError(w, err)
				return
			}
		}
		_, err = s.db.ExecContext(ctx, `insert into web_search_settings(id,enabled,provider,api_key_ciphertext,api_key_nonce,base_url,max_results,timeout_ms,max_rounds,max_page_chars,updated_at)
  values(1,$1,$2,$3,$4,nullif($5,''),$6,$7,$8,$9,$10) on conflict(id) do update set enabled=excluded.enabled,provider=excluded.provider,
  api_key_ciphertext=case when $11 and web_search_settings.provider=excluded.provider then web_search_settings.api_key_ciphertext else excluded.api_key_ciphertext end,
  api_key_nonce=case when $11 and web_search_settings.provider=excluded.provider then web_search_settings.api_key_nonce else excluded.api_key_nonce end,
  base_url=excluded.base_url,max_results=excluded.max_results,timeout_ms=excluded.timeout_ms,max_rounds=excluded.max_rounds,max_page_chars=excluded.max_page_chars,updated_at=excluded.updated_at`,
			req.Enabled, req.Provider, ciphertext, nonce, req.BaseURL, req.MaxResults, req.TimeoutMs, req.MaxRounds, req.MaxPageChars, time.Now().UnixMilli(), preserve)
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		admin.Audit(r, "web_search_settings.update", "", "", nil)
		current, err = s.Config(ctx)
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
	}
	httpapi.JSON(w, 200, fields{"enabled": current.Enabled, "provider": current.Provider, "apiKeySet": current.APIKey != "", "apiKeySource": current.keySource, "apiKeyUnreadable": current.unreadable,
		"baseUrl": store.Nullable(current.BaseURL), "baseUrlSource": current.urlSource, "maxResults": current.MaxResults, "timeoutMs": current.TimeoutMs, "maxRounds": current.MaxRounds, "maxPageChars": current.MaxPageChars, "source": current.source, "updatedAt": current.updated})
}
