package gateway

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

func providerTestConfig(provider, base string) searchConfig {
	return searchConfig{
		Enabled: true, Provider: provider, APIKey: "test-provider-key", BaseURL: base,
		MaxResults: 1, MaxPageChars: 100, TimeoutMs: 1000, MaxRounds: 1,
	}
}

func TestSearchProviders(t *testing.T) {
	query := "test & " + strings.Repeat("问", 130)
	domains := []string{"example.test"}
	for _, tt := range []struct {
		provider, method, path, header, credential, contentKey string
		payload                                                fields
	}{
		{"tavily", "POST", "/search", "Authorization", "Bearer test-provider-key", "content", fields{"query": query, "max_results": 1, "search_depth": "basic", "include_domains": domains}},
		{"brave", "GET", "/res/v1/web/search", "X-Subscription-Token", "test-provider-key", "description", nil},
		{"exa", "POST", "/search", "X-API-Key", "test-provider-key", "text", fields{"query": query, "numResults": 1, "contents": fields{"text": fields{"maxCharacters": 100}}, "includeDomains": domains}},
		{"deepseek", "POST", "/v1/tools/search", "Authorization", "Bearer test-provider-key", "snippet", fields{"query": string([]rune(query)[:128]), "count": 1}},
		{"searxng", "GET", "/search", "Authorization", "", "content", nil},
	} {
		t.Run(tt.provider, func(t *testing.T) {
			upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/base"+tt.path || r.Method != tt.method || r.Header.Get(tt.header) != tt.credential {
					t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
				}
				if tt.method == "POST" {
					if r.Header.Get("Content-Type") != "application/json" {
						t.Error("expected JSON content type")
					}
					want, err := json.Marshal(tt.payload)
					if err != nil {
						t.Error(err)
						return
					}
					var got fields
					if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
						t.Error(err)
						return
					}
					actual, err := json.Marshal(got)
					if err != nil || !bytes.Equal(want, actual) {
						t.Errorf("unexpected request payload: %v", got)
					}
				} else {
					params := r.URL.Query()
					if params.Get("q") != query {
						t.Errorf("unexpected search query: %v", params)
					}
					if tt.provider == "brave" && params.Get("count") != "1" {
						t.Error("missing Brave result count")
					}
					if tt.provider == "searxng" && params.Get("format") != "json" {
						t.Error("missing SearXNG output format")
					}
				}
				body := fields{"results": []fields{
					{"url": "https://wrongexample.test"},
					{"url": "https://example.test.invalid"},
					{"url": "https://a.EXAMPLE.test/1", "title": "First", tt.contentKey: "<b>甲</b> &amp;  " + strings.Repeat("乙", 120)},
					{"url": "https://example.test/2", "title": "Second"},
				}}
				if tt.provider == "brave" {
					body = fields{"web": body}
				}
				json.NewEncoder(w).Encode(body)
			}))
			defer upstream.Close()
			cfg := providerTestConfig(tt.provider, upstream.URL+"/base/")
			summary, urls, err := cfg.search(t.Context(), "  "+query+"  ", domains)
			want := "1. First — https://a.EXAMPLE.test/1\n甲 & " + strings.Repeat("乙", 96) + "…"
			if err != nil || !slices.Equal(urls, []string{"https://a.EXAMPLE.test/1"}) || summary != want {
				t.Fatalf("search returned %q, %v, %v", summary, urls, err)
			}
		})
	}
}

func TestSearchProviderFailures(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/slow/search":
			<-r.Context().Done()
		case "/empty/search":
			json.NewEncoder(w).Encode(fields{"results": []fields{}})
		case "/large/search":
			w.Write([]byte(strings.Repeat(" ", (4<<20)+1)))
		default:
			http.Error(w, "test-provider-key", http.StatusTooManyRequests)
		}
	}))
	defer upstream.Close()
	for _, tt := range []struct{ path, match string }{{"/empty", "found nothing"}, {"/large", "4096 KB"}, {"/error", "429: ***"}} {
		cfg := providerTestConfig("tavily", upstream.URL+tt.path)
		_, _, err := cfg.search(t.Context(), "query", nil)
		if err == nil || !strings.Contains(err.Error(), tt.match) || strings.Contains(err.Error(), cfg.APIKey) {
			t.Errorf("%s: unexpected error %v", tt.path, err)
		}
	}
	cfg := providerTestConfig("searxng", upstream.URL+"/slow")
	_, _, err := cfg.search(t.Context(), "query", nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("expected timeout, got %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err = cfg.search(ctx, "query", nil)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("expected outer cancellation, got %v", err)
	}
}
