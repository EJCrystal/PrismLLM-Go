package upstream

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

type headerProfile struct {
	ID        string            `json:"id"`
	Name      string            `json:"name"`
	Version   string            `json:"version"`
	Headers   map[string]string `json:"headers"`
	Source    string            `json:"source"`
	FetchedAt int64             `json:"fetchedAt"`
}

const DefaultCodexVersion = "0.180.0"

var profileIDs = []string{"claude", "codex", "google"}
var profileVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._+-]{0,99}$`)
var profileFeeds = map[string]string{
	"claude": "https://registry.npmjs.org/@anthropic-ai/claude-code/latest",
	"codex":  "https://api.github.com/repos/openai/codex/releases/latest",
	"google": "https://registry.npmjs.org/@google/genai/latest",
}

func bundledProfile(id, version string) headerProfile {
	p := headerProfile{ID: id, Version: version, Headers: map[string]string{}}
	switch id {
	case "claude":
		p.Name, p.Source = "Claude Code", "npm:@anthropic-ai/claude-code"
		if version == "" {
			p.Version = "2.1.312"
		}
		p.Headers = map[string]string{"User-Agent": "claude-cli/" + p.Version + " (external, cli)", "x-app": "cli", "x-stainless-lang": "js", "x-stainless-package-version": "0.94.0", "x-stainless-runtime": "node", "x-stainless-retry-count": "0"}
	case "codex":
		p.Name, p.Source = "Codex", "github:openai/codex"
		if version == "" {
			p.Version = DefaultCodexVersion
		}
		p.Headers = map[string]string{
			"User-Agent": "codex-tui/" + p.Version + " (Ubuntu 26.4.0; x86_64) VTE/8400 (codex-tui; " + p.Version + ")",
			"originator": "codex-tui",
			"version":    p.Version,
		}
	case "google":
		p.Name, p.Source = "Google Gen AI SDK", "npm:@google/genai"
		if version == "" {
			p.Version = "2.32.0"
		}
		p.Headers = map[string]string{"User-Agent": "google-genai-sdk/" + p.Version, "x-goog-api-client": "google-genai-sdk/" + p.Version}
	}
	return p
}

func (p headerProfile) valid() bool {
	if !slices.Contains(profileIDs, p.ID) || !httpapi.ValidName(p.Name) || !profileVersion.MatchString(p.Version) || len(p.Headers) > 64 {
		return false
	}
	seen := map[string]bool{}
	for name, v := range p.Headers {
		name = strings.ToLower(name)
		if seen[name] || !channel.ValidHeaderName(name) || !channel.OverrideValueOK(v) || channel.ManagedHeader(name) {
			return false
		}
		seen[name] = true
	}
	return seen["user-agent"]
}

func (s *Service) activeProfile(ctx context.Context, id string) (map[string]string, error) {
	if id == "none" {
		return nil, nil
	}
	var p headerProfile
	var raw string
	err := s.db.QueryRowContext(ctx, `select v.profile_id,v.name,v.version,v.headers from upstream_header_profile_versions v
  left join upstream_header_profile_pins p using(profile_id) where v.profile_id=$1
  order by (p.version=v.version) desc nulls last,v.fetched_at desc,v.version desc limit 1`, id).Scan(&p.ID, &p.Name, &p.Version, &raw)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	if err == nil && json.Unmarshal([]byte(raw), &p.Headers) == nil && p.valid() {
		return p.Headers, nil
	}
	return bundledProfile(id, "").Headers, nil
}

func headerInterval() time.Duration {
	return min(max(config.Milliseconds("UPSTREAM_HEADER_REFRESH_INTERVAL_MS", 3600000), time.Minute), 7*24*time.Hour)
}

func (s *Service) headerCatalog(ctx context.Context) (fields, error) {
	var checked int64
	var success *int64
	var lastErr *string
	err := s.db.QueryRowContext(ctx, "select checked_at,success_at,last_error from upstream_header_catalog_state where id=1").Scan(&checked, &success, &lastErr)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	history := map[string][]headerProfile{}
	pins := map[string]string{}
	rows, err := s.db.QueryContext(ctx, `select v.profile_id,v.name,v.version,v.headers,v.source,v.fetched_at,coalesce(p.version=v.version,false)
 from upstream_header_profile_versions v left join upstream_header_profile_pins p using(profile_id) order by v.fetched_at desc,v.version desc`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var p headerProfile
		var raw string
		var pinned bool
		if err = rows.Scan(&p.ID, &p.Name, &p.Version, &raw, &p.Source, &p.FetchedAt, &pinned); err != nil {
			return nil, err
		}
		if json.Unmarshal([]byte(raw), &p.Headers) != nil || !p.valid() {
			continue
		}
		if pinned {
			pins[p.ID] = p.Version
		}
		history[p.ID] = append(history[p.ID], p)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	var profiles []headerProfile
	var versions []string
	for _, id := range profileIDs {
		match := bundledProfile(id, "")
		for _, p := range history[id] {
			if pins[id] == "" || pins[id] == p.Version {
				match = p
				break
			}
		}
		profiles = append(profiles, match)
		versions = append(versions, id+"@"+match.Version)
	}
	return fields{"revision": strings.Join(versions, "|"), "checkedAt": checked, "successAt": success, "lastError": lastErr,
		"refreshing": s.headerRefresh.Load(), "autoRefreshEnabled": config.Bool("UPSTREAM_HEADER_REFRESH_ENABLED", true),
		"refreshIntervalMs": headerInterval().Milliseconds(), "profiles": profiles, "history": history, "pins": pins}, nil
}

func (s *Service) fetchProfileJSON(ctx context.Context, endpoint string, target any) bool {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil || req.URL.Scheme != "https" || req.URL.User != nil {
		return false
	}
	req.Header.Set("User-Agent", "PrismLLM-header-catalog/1.0")
	req.Header.Set("Accept", "application/json")
	client := http.Client{Transport: s.transport, Timeout: 15 * time.Second, CheckRedirect: func(r *http.Request, via []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return false
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, (1<<20)+1))
	return err == nil && len(data) <= 1<<20 && json.Unmarshal(data, target) == nil
}

func (s *Service) refreshHeaders(ctx context.Context) error {
	if !s.headerRefresh.CompareAndSwap(false, true) {
		return nil
	}
	defer s.headerRefresh.Store(false)
	checked := time.Now().UnixMilli()
	updates := make([]headerProfile, len(profileIDs))
	var group sync.WaitGroup
	for i, id := range profileIDs {
		group.Go(func() {
			var response struct {
				Version string
				Tag     string `json:"tag_name"`
			}
			if !s.fetchProfileJSON(ctx, profileFeeds[id], &response) {
				return
			}
			if id == "codex" {
				response.Version = strings.TrimPrefix(strings.TrimPrefix(response.Tag, "rust-v"), "v")
			}
			if profileVersion.MatchString(response.Version) {
				updates[i] = bundledProfile(id, response.Version)
			}
		})
	}
	var failures []string
	var manifest struct {
		SchemaVersion int
		Profiles      []headerProfile
	}
	manifest.SchemaVersion = 1
	if endpoint := config.String("UPSTREAM_HEADER_CATALOG_URL", ""); endpoint != "" {
		ok := s.fetchProfileJSON(ctx, endpoint, &manifest) && manifest.SchemaVersion == 1 && len(manifest.Profiles) > 0
		seen := map[string]bool{}
		for _, p := range manifest.Profiles {
			if !p.valid() || seen[p.ID] {
				ok = false
				break
			}
			seen[p.ID] = true
		}
		if !ok {
			failures = append(failures, "manifest:invalid_response")
			manifest.Profiles = nil
		}
	}
	group.Wait()
	for _, p := range manifest.Profiles {
		p.Source = "manifest"
		updates[slices.Index(profileIDs, p.ID)] = p
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var success *int64
	for i, p := range updates {
		if p.ID == "" {
			failures = append(failures, profileIDs[i]+":request_failed")
			continue
		}
		data, _ := json.Marshal(p.Headers)
		result, err := tx.ExecContext(ctx, `insert into upstream_header_profile_versions(profile_id,version,name,headers,source,fetched_at)
   values($1,$2,$3,$4,$5,$6) on conflict(profile_id,version) do update set fetched_at=excluded.fetched_at
   where upstream_header_profile_versions.headers::jsonb=excluded.headers::jsonb`, p.ID, p.Version, p.Name, string(data), p.Source, checked)
		if err != nil {
			return err
		}
		if n, _ := result.RowsAffected(); n == 0 {
			failures = append(failures, p.ID+":version_conflict")
			continue
		}
		success = &checked
	}
	_, err = tx.ExecContext(ctx, `delete from upstream_header_profile_versions where (profile_id,version) in (
 select profile_id,version from (select profile_id,version,row_number() over(partition by profile_id order by fetched_at desc) as n from upstream_header_profile_versions) v where n>20)
 and (profile_id,version) not in (select profile_id,version from upstream_header_profile_pins)`)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, `insert into upstream_header_catalog_state(id,checked_at,success_at,last_error) values(1,$1,$2,nullif($3,''))
 on conflict(id) do update set checked_at=excluded.checked_at,success_at=coalesce(excluded.success_at,upstream_header_catalog_state.success_at),last_error=excluded.last_error`, checked, success, strings.Join(failures, "; "))
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Service) RunHeaderRefresh(ctx context.Context) {
	if !config.Bool("UPSTREAM_HEADER_REFRESH_ENABLED", true) {
		return
	}
	timer := time.NewTicker(headerInterval())
	defer timer.Stop()
	for {
		if err := s.refreshHeaders(ctx); err != nil && ctx.Err() == nil {
			log.Printf("header catalog refresh failed: %T", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}
