package requestlog

import (
	"encoding/json"
	"errors"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
)

// storedLog preserves nullable columns that a live Go request populates from
// its runtime state. A restored record may legitimately contain null or zero.
type storedLog struct {
	Stream           *bool
	FirstTokenMs     *int64
	UpstreamAttempts *int
}

// DecodeLegacy restores Kotlin's DurableRequestLog for direct insertion. The
// serialized snapshot owns the original prices, capture policy and timestamp.
func DecodeLegacy(raw json.RawMessage) (Entry, error) {
	var record struct {
		Entry
		Stream                                          *bool
		FirstTokenMs                                    *int64
		UpstreamAttempts                                *int
		InputTokens, OutputTokens, CachedTokens         *int64
		CachedWriteTokens, ReasoningTokens, TotalTokens *int64
		CostAmount, CostCurrency, PricingMode           string
		priceRates
		PerRequestPrice              *string
		PriceTiersJSON, AttemptsJSON string
		RequestBody                  *string
		RequestBodySizeBytes         *int
		RequestBodySizeExact         *bool
		RequestBodyTruncated         bool
	}
	if err := json.Unmarshal(raw, &record); err != nil {
		return Entry{}, err
	}
	l := record.Entry
	if l.RequestID == "" || l.StatusCode == 0 || l.CreatedAt == 0 {
		return Entry{}, errors.New("incomplete legacy request log")
	}
	switch l.Protocol {
	case protocol.Chat, protocol.Responses, protocol.Messages, protocol.Gemini:
	default:
		return Entry{}, errors.New("unknown legacy request protocol")
	}
	l.stored = &storedLog{record.Stream, record.FirstTokenMs, record.UpstreamAttempts}
	if record.Stream != nil {
		l.Stream = *record.Stream
	}
	if record.FirstTokenMs != nil {
		l.FirstTokenMs = *record.FirstTokenMs
	}
	l.Cost = record.CostAmount
	l.Price = &Price{Currency: record.CostCurrency, Mode: record.PricingMode, priceRates: record.priceRates, PerRequest: record.PerRequestPrice}
	if err := json.Unmarshal([]byte(record.PriceTiersJSON), &l.Price.Tiers); err != nil {
		return Entry{}, errors.New("invalid legacy price tiers")
	}
	if err := json.Unmarshal([]byte(record.AttemptsJSON), &l.Attempts); err != nil {
		return Entry{}, errors.New("invalid legacy request attempts")
	}
	for _, a := range l.Attempts {
		if l.Cost != "" && !a.Skipped && a.Billing != nil && a.Billing.CostUSD == nil {
			l.PartialCost = true
		}
	}
	read := func(value *int64, field protocol.UsageFields) int64 {
		if value == nil {
			return 0
		}
		l.Usage.Fields |= field
		return *value
	}
	l.Usage.Input = read(record.InputTokens, protocol.UsageInput)
	l.Usage.Output = read(record.OutputTokens, protocol.UsageOutput)
	l.Usage.Cached = read(record.CachedTokens, protocol.UsageCached)
	l.Usage.CacheWrite = read(record.CachedWriteTokens, protocol.UsageCacheWrite)
	l.Usage.Reasoning = read(record.ReasoningTokens, protocol.UsageReasoning)
	l.Usage.Total = read(record.TotalTokens, protocol.UsageTotal)
	l.BodySize, l.Truncated = record.RequestBodySizeBytes, record.RequestBodyTruncated
	l.BodySizeLowerBound = record.RequestBodySizeExact != nil && !*record.RequestBodySizeExact
	if record.RequestBody != nil {
		l.Body = []byte(*record.RequestBody)
	}
	return l, nil
}
