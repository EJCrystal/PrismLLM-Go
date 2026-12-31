package websearch

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
)

var searchBaseURLs = map[string]string{
	"tavily":   "https://api.tavily.com",
	"brave":    "https://api.search.brave.com",
	"exa":      "https://api.exa.ai",
	"deepseek": "https://api.deepseek.com",
}

func (c Config) searchRequest(ctx context.Context, query string, domains []string) (*http.Request, error) {
	base := strings.TrimRight(c.BaseURL, "/")
	if base == "" {
		base = searchBaseURLs[c.Provider]
	}
	endpoint := base + "/search"
	headers := make(http.Header)
	var payload fields
	switch c.Provider {
	case "tavily":
		headers.Set("Authorization", "Bearer "+c.APIKey)
		payload = fields{"query": query, "max_results": c.MaxResults, "search_depth": "basic"}
		if len(domains) > 0 {
			payload["include_domains"] = domains
		}
	case "exa":
		headers.Set("X-API-Key", c.APIKey)
		payload = fields{
			"query": query, "numResults": c.MaxResults,
			"contents": fields{"text": fields{"maxCharacters": c.MaxPageChars}},
		}
		if len(domains) > 0 {
			payload["includeDomains"] = domains
		}
	case "deepseek":
		endpoint = base + "/v1/tools/search"
		headers.Set("Authorization", "Bearer "+c.APIKey)
		payload = fields{"query": httpapi.Clip(query, 128), "count": c.MaxResults}
	case "brave":
		headers.Set("X-Subscription-Token", c.APIKey)
		params := url.Values{"q": {query}, "count": {strconv.Itoa(c.MaxResults)}}
		endpoint = base + "/res/v1/web/search?" + params.Encode()
	case "searxng":
		endpoint += "?" + url.Values{"q": {query}, "format": {"json"}}.Encode()
	default:
		return nil, errors.New("unknown web search provider")
	}
	method := http.MethodGet
	var body io.Reader
	if payload != nil {
		method = http.MethodPost
		headers.Set("Content-Type", "application/json")
		data, err := json.Marshal(payload)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, body)
	if err != nil {
		return nil, err
	}
	req.Header = headers
	return req, nil
}

func (c Config) Search(ctx context.Context, query string, allowedDomains []string) (string, []string, error) {
	query = strings.TrimSpace(query)
	if query == "" {
		return "", nil, errors.New("搜索词不能为空")
	}
	if !c.Enabled || !c.valid() {
		return "", nil, errors.New("web search unavailable")
	}
	req, err := c.searchRequest(ctx, query, allowedDomains)
	if err != nil {
		return "", nil, err
	}
	client := http.Client{
		Timeout:       time.Duration(c.TimeoutMs) * time.Millisecond,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	res, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer res.Body.Close()
	const maxBytes = 4 << 20
	data, err := io.ReadAll(io.LimitReader(res.Body, maxBytes+1))
	if err != nil {
		return "", nil, err
	}
	if len(data) > maxBytes {
		return "", nil, errors.New("搜索响应超过 4096 KB 上限")
	}
	if res.StatusCode < 200 || res.StatusCode >= 300 {
		message := string(data)
		if c.APIKey != "" {
			message = strings.ReplaceAll(message, c.APIKey, "***")
		}
		return "", nil, fmt.Errorf("%s %d: %s", c.Provider, res.StatusCode, httpapi.Clip(requestlog.ScrubError(message), 500))
	}
	var response struct {
		Results []json.RawMessage
		Web     struct{ Results []json.RawMessage }
	}
	if err := json.Unmarshal(data, &response); err != nil {
		return "", nil, err
	}
	results := response.Results
	if c.Provider == "brave" {
		results = response.Web.Results
	}
	return c.searchSummary(results, allowedDomains)
}

func searchHostAllowed(address string, domains []string) bool {
	if len(domains) == 0 {
		return true
	}
	parsed, err := url.Parse(address)
	if err != nil {
		return false
	}
	host := strings.ToLower(parsed.Hostname())
	for _, domain := range domains {
		wanted := strings.TrimLeft(strings.ToLower(strings.TrimSpace(domain)), ".")
		if wanted != "" && (host == wanted || strings.HasSuffix(host, "."+wanted)) {
			return true
		}
	}
	return false
}

var searchHTMLTag = regexp.MustCompile("<[^>]*>")

func (c Config) searchSummary(results []json.RawMessage, domains []string) (string, []string, error) {
	var summaries, urls []string
	for _, raw := range results {
		var page struct{ Title, URL, Content, Description, Text, Summary, Snippet string }
		if json.Unmarshal(raw, &page) != nil || strings.TrimSpace(page.URL) == "" || !searchHostAllowed(page.URL, domains) {
			continue
		}
		if strings.TrimSpace(page.Title) == "" {
			page.Title = page.URL
		}
		text := page.Content
		switch c.Provider {
		case "brave":
			text = page.Description
		case "exa":
			text = page.Text
		case "deepseek":
			text = page.Summary
			if strings.TrimSpace(text) == "" {
				text = page.Snippet
			}
		}
		plain := html.UnescapeString(searchHTMLTag.ReplaceAllString(text, " "))
		plain = strings.Join(strings.Fields(plain), " ")
		clipped := httpapi.Clip(plain, c.MaxPageChars)
		if len(clipped) < len(plain) {
			clipped = strings.TrimRightFunc(clipped, unicode.IsSpace) + "…"
		}
		urls = append(urls, page.URL)
		entry := fmt.Sprintf("%d. %s — %s", len(urls), page.Title, page.URL)
		if clipped != "" {
			entry += "\n" + clipped
		}
		summaries = append(summaries, entry)
		if len(urls) == c.MaxResults {
			break
		}
	}
	if len(urls) == 0 {
		return "", nil, fmt.Errorf("%s found nothing", c.Provider)
	}
	return strings.Join(summaries, "\n\n"), urls, nil
}
