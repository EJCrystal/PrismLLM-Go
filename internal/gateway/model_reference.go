package gateway

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

type referencePrice struct{ provider, input, output, cached string }

var baselinePrices = map[string]referencePrice{
	"gpt-4o":                  {"OpenAI", "2.50", "10.00", "1.25"},
	"gpt-4o-mini":             {"OpenAI", "0.15", "0.60", "0.075"},
	"gpt-4o-2024-11-20":       {"OpenAI", "2.50", "10.00", "1.25"},
	"gpt-4o-2024-08-06":       {"OpenAI", "2.50", "10.00", "1.25"},
	"gpt-4o-mini-2024-07-18":  {"OpenAI", "0.15", "0.60", "0.075"},
	"gpt-4-turbo":             {"OpenAI", "10.00", "30.00", ""},
	"gpt-4":                   {"OpenAI", "30.00", "60.00", ""},
	"gpt-3.5-turbo":           {"OpenAI", "0.50", "1.50", ""},
	"o1":                      {"OpenAI", "15.00", "60.00", "7.50"},
	"o1-preview":              {"OpenAI", "15.00", "60.00", "7.50"},
	"o1-mini":                 {"OpenAI", "1.10", "4.40", "0.55"},
	"o3":                      {"OpenAI", "2.00", "8.00", "0.50"},
	"o3-mini":                 {"OpenAI", "1.10", "4.40", "0.55"},
	"o4-mini":                 {"OpenAI", "1.10", "4.40", "0.275"},
	"chatgpt-4o-latest":       {"OpenAI", "5.00", "20.00", "2.50"},
	"deepseek-chat":           {"DeepSeek", "0.27", "1.10", "0.07"},
	"deepseek-v3":             {"DeepSeek", "0.27", "1.10", "0.07"},
	"deepseek-reasoner":       {"DeepSeek", "0.55", "2.19", "0.14"},
	"deepseek-r1":             {"DeepSeek", "0.55", "2.19", "0.14"},
	"claude-3-7-sonnet":       {"Anthropic", "3.00", "15.00", "0.30"},
	"claude-3.7-sonnet":       {"Anthropic", "3.00", "15.00", "0.30"},
	"claude-3-5-sonnet":       {"Anthropic", "3.00", "15.00", "0.30"},
	"claude-3.5-sonnet":       {"Anthropic", "3.00", "15.00", "0.30"},
	"claude-3-5-haiku":        {"Anthropic", "0.80", "4.00", "0.08"},
	"claude-3.5-haiku":        {"Anthropic", "0.80", "4.00", "0.08"},
	"claude-3-opus":           {"Anthropic", "15.00", "75.00", "1.50"},
	"claude-3.0-opus":         {"Anthropic", "15.00", "75.00", "1.50"},
	"claude-3-haiku":          {"Anthropic", "0.25", "1.25", "0.03"},
	"gemini-2.5-flash":        {"Google", "0.10", "0.40", "0.025"},
	"gemini-2.5-pro":          {"Google", "1.25", "5.00", "0.3125"},
	"gemini-2.0-flash":        {"Google", "0.10", "0.40", "0.025"},
	"gemini-1.5-flash":        {"Google", "0.075", "0.30", "0.01875"},
	"gemini-1.5-pro":          {"Google", "1.25", "5.00", "0.3125"},
	"qwen-turbo":              {"Qwen", "0.05", "0.20", ""},
	"qwen-plus":               {"Qwen", "0.11", "0.28", ""},
	"qwen-max":                {"Qwen", "0.28", "1.33", ""},
	"qwen-long":               {"Qwen", "0.07", "0.28", ""},
	"qwen2.5-72b-instruct":    {"Qwen", "0.35", "0.40", ""},
	"qwen2.5-32b-instruct":    {"Qwen", "0.20", "0.20", ""},
	"qwen2.5-7b-instruct":     {"Qwen", "0.07", "0.07", ""},
	"glm-4-plus":              {"Zhipu AI", "0.70", "1.40", ""},
	"glm-4-air":               {"Zhipu AI", "0.14", "0.14", ""},
	"glm-4-flash":             {"Zhipu AI", "0.00", "0.00", ""},
	"llama-3.3-70b-instruct":  {"Meta", "0.13", "0.39", ""},
	"llama-3.3-70b":           {"Meta", "0.13", "0.39", ""},
	"llama-3.1-405b-instruct": {"Meta", "0.80", "2.40", ""},
	"llama-3.1-70b-instruct":  {"Meta", "0.13", "0.39", ""},
	"llama-3.1-8b-instruct":   {"Meta", "0.02", "0.05", ""},
}

type catalogModel struct {
	ID          string `json:"id"`
	CanonicalID string `json:"canonicalId"`
	Provider    string `json:"provider"`
	ProviderID  string `json:"providerId"`
	Developer   string `json:"developer"`
	DeveloperID string `json:"developerId"`
	price       referencePrice
}

var referenceSuffix = regexp.MustCompile(`-(?:\d{4}-?\d{2}-?\d{2}|latest)$`)

func modelAliases(id string) []string {
	lower := strings.ToLower(strings.TrimSpace(id))
	stripped := lower
	if provider, model, ok := strings.Cut(lower, "/"); ok && slices.Contains([]string{"openai", "anthropic", "deepseek", "google", "meta-llama", "meta", "alibaba", "zhipuai", "qwen"}, provider) {
		stripped = model
	}
	stem := referenceSuffix.ReplaceAllString(stripped, "")
	return httpapi.Distinct([]string{lower, stripped, strings.ReplaceAll(stripped, "-", "."), strings.ReplaceAll(stripped, ".", "-"), stem, strings.ReplaceAll(stem, ".", "-"), strings.ReplaceAll(stem, "-", ".")})
}

type catalogIndex map[string][]catalogModel

// Only public catalog data are shared. Model IDs from admin requests are
// matched locally and never sent to models.dev.
var referenceCache struct {
	sync.Mutex
	loaded, lastAttempt time.Time
	snapshot            catalogIndex
}

// runReferenceRefresh preloads prices and refreshes the snapshot before its daily expiry.
func (s *Server) runReferenceRefresh(ctx context.Context) {
	ticker := time.NewTimer(23 * time.Hour)
	defer ticker.Stop()
	for ctx.Err() == nil {
		s.loadReferenceCatalog(ctx, 23*time.Hour)
		ticker.Reset(23 * time.Hour)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func (s *Server) referenceCatalog(ctx context.Context) catalogIndex {
	return s.loadReferenceCatalog(ctx, 24*time.Hour)
}

func (s *Server) loadReferenceCatalog(ctx context.Context, maxAge time.Duration) catalogIndex {
	cache := &referenceCache
	cache.Lock()
	defer cache.Unlock()
	if time.Since(cache.loaded) >= maxAge && time.Since(cache.lastAttempt) >= time.Minute {
		cache.lastAttempt = time.Now()
		if snapshot, err := s.fetchCatalog(ctx); err == nil {
			cache.snapshot, cache.loaded = snapshot, time.Now()
		}
	}
	if time.Since(cache.loaded) > 48*time.Hour {
		return nil
	}
	return cache.snapshot
}

func (s *Server) fetchCatalog(parent context.Context) (catalogIndex, error) {
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, "GET", "https://models.dev/catalog.json", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "PrismLLM-Go/1.0")
	client := http.Client{Transport: s.transport}
	res, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return nil, errors.New("models.dev 请求失败")
	}
	var body struct {
		Providers map[string]struct {
			Name   string
			Models map[string]struct {
				Canonical string `json:"canonical_model_id"`
				Cost      map[string]any
			}
		}
	}
	decoder := json.NewDecoder(io.LimitReader(res.Body, 64<<20))
	decoder.UseNumber()
	if err = decoder.Decode(&body); err != nil {
		return nil, err
	}
	result := catalogIndex{}
	price := func(value any) string {
		if n := quotaNumber(value); n != nil && n.Sign() >= 0 {
			return quotaDecimal(n, 20)
		}
		return ""
	}
	for _, pid := range slices.Sorted(maps.Keys(body.Providers)) {
		provider := body.Providers[pid]
		name := preferText(provider.Name, pid)
		for _, id := range slices.Sorted(maps.Keys(provider.Models)) {
			model := provider.Models[id]
			canonical := preferText(model.Canonical, id)
			developerID, _, ok := strings.Cut(canonical, "/")
			if !ok {
				developerID = pid
			}
			entry := catalogModel{ID: id, Provider: name, ProviderID: pid, CanonicalID: canonical, DeveloperID: developerID,
				Developer: preferText(body.Providers[developerID].Name, developerID),
				price:     referencePrice{name, price(model.Cost["input"]), price(model.Cost["output"]), price(model.Cost["cache_read"])}}
			for _, alias := range httpapi.Distinct(append(modelAliases(id), modelAliases(canonical)...)) {
				result[alias] = append(result[alias], entry)
			}
		}
	}
	if len(result) == 0 {
		return nil, errors.New("模型目录为空")
	}
	return result, nil
}

func (s *Server) priceReference(w http.ResponseWriter, r *http.Request) {
	model := strings.TrimSpace(r.URL.Query().Get("model"))
	if model == "" {
		httpapi.Fail(w, 400, "invalid_model", "缺少模型名称")
		return
	}
	respond := func(matched, source string, price referencePrice) {
		httpapi.JSON(w, 200, fields{"model": model, "matchedModel": matched, "currency": "USD", "provider": price.provider, "source": source,
			"inputPricePerMillion": price.input, "outputPricePerMillion": price.output, "cachedInputPricePerMillion": store.Nullable(price.cached)})
	}
	aliases := modelAliases(model)
	for _, alias := range aliases {
		if price, ok := baselinePrices[alias]; ok {
			respond(alias, "官方基准价", price)
			return
		}
	}
	index := s.referenceCatalog(r.Context())
	for _, alias := range aliases {
		for _, m := range index[alias] {
			if m.price.input != "" && m.price.output != "" {
				respond(m.CanonicalID, "models.dev ("+m.Provider+")", m.price)
				return
			}
		}
	}
	httpapi.Fail(w, 404, "reference_price_not_found", "未在参考价库中找到该模型的单价，可直接手动输入")
}

func (s *Server) modelSuggestions(w http.ResponseWriter, r *http.Request) {
	var req struct{ Models []string }
	if !httpapi.Decode(w, r, &req) {
		return
	}
	models := slices.DeleteFunc(httpapi.Distinct(req.Models), func(id string) bool { return id == "" })
	if len(models) > 500 {
		httpapi.Fail(w, 400, "too_many_models", "一次最多匹配 500 个模型")
		return
	}
	index := s.referenceCatalog(r.Context())
	data := []fields{}
	if index == nil {
		httpapi.JSON(w, 200, fields{"loaded": false, "error": "暂时无法读取 models.dev 参考库", "data": data})
		return
	}
	for _, id := range models {
		aliases := modelAliases(id)
		exact := aliases[:min(2, len(aliases))]
		matches := []catalogModel{}
		seen := map[catalogModel]bool{}
		var direct []catalogModel
		for _, alias := range aliases {
			for _, m := range index[alias] {
				if seen[m] {
					continue
				}
				seen[m] = true
				matches = append(matches, m)
				if slices.Contains(exact, strings.ToLower(m.ID)) || slices.Contains(exact, strings.ToLower(m.CanonicalID)) {
					direct = append(direct, m)
				}
			}
		}
		if len(direct) > 0 {
			matches = direct
		}
		slices.SortFunc(matches, func(a, b catalogModel) int {
			return cmp.Or(cmp.Compare(a.Provider, b.Provider), cmp.Compare(a.ID, b.ID))
		})
		data = append(data, fields{"model": id, "candidates": matches})
	}
	httpapi.JSON(w, 200, fields{"loaded": true, "error": nil, "data": data})
}
