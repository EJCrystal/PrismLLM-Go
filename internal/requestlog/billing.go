package requestlog

import (
	"encoding/json"
	"math/big"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
)

// AttemptBilling captures usage and prices for an individual upstream call.
// Nullable amounts distinguish missing observations from a known zero.
type AttemptBilling struct {
	InputTokens     *int64  `json:"inputTokens"`
	OutputTokens    *int64  `json:"outputTokens"`
	CachedTokens    *int64  `json:"cachedTokens"`
	CachedWrite     *int64  `json:"cachedWriteTokens"`
	TotalTokens     *int64  `json:"totalTokens"`
	CostUSD         *string `json:"costUsd"`
	PricingMode     *string `json:"pricingMode"`
	InputRate       *string `json:"inputRate"`
	OutputRate      *string `json:"outputRate"`
	CachedRate      *string `json:"cachedRate"`
	WriteRate       *string `json:"writeRate"`
	PerRequestPrice *string `json:"perRequestPrice"`
	TiersJSON       *string `json:"tiersJson,omitempty"`
	Source          *string `json:"source,omitempty"`
}

// BillAttempt uses the selected pricing snapshot, including known zero-cost failures under per-request pricing.
func (l Entry) BillAttempt(succeeded bool) *AttemptBilling {
	bill := &AttemptBilling{}
	u, fields := l.Usage, l.usageFields()
	bill.InputTokens = tokenValue(fields, protocol.UsageInput, u.Input)
	bill.OutputTokens = tokenValue(fields, protocol.UsageOutput, u.Output)
	bill.TotalTokens = tokenValue(fields, protocol.UsageTotal, u.Total)
	bill.CachedTokens = tokenValue(fields, protocol.UsageCached, u.Cached)
	bill.CachedWrite = tokenValue(fields, protocol.UsageCacheWrite, u.CacheWrite)
	if p := l.Price; p != nil {
		bill.PricingMode, bill.InputRate, bill.OutputRate = &p.Mode, &p.Input, &p.Output
		bill.CachedRate, bill.WriteRate, bill.PerRequestPrice = p.Cached, p.Write, p.PerRequest
		source := "DEFAULT"
		if p.ChannelID != "" {
			source = "CHANNEL"
		}
		bill.Source = &source
		if len(p.Tiers) > 0 {
			data, _ := json.Marshal(p.Tiers)
			text := string(data)
			bill.TiersJSON = &text
		}
		charge := p.charge(l.Usage, fields, succeeded)
		if charge != "" {
			bill.CostUSD = &charge
		}
	}
	return bill
}

// TotalAttemptCost returns the known cost of the attempts and whether any attempted charge is missing.
func TotalAttemptCost(attempts []Attempt) (cost string, partial, observed bool) {
	total := new(big.Rat)
	var known, missing bool
	for _, attempt := range attempts {
		bill := attempt.Billing
		if attempt.Skipped || bill == nil {
			continue
		}
		observed = true
		if bill.CostUSD == nil {
			missing = true
			continue
		}
		if amount, ok := new(big.Rat).SetString(*bill.CostUSD); ok {
			total.Add(total, amount)
			known = true
		}
	}
	if known {
		return total.FloatString(8), missing, observed
	}
	return "", false, observed
}

const totalUsageFields = protocol.UsageTotal | protocol.UsageInput | protocol.UsageOutput

func (l Entry) usageFields() protocol.UsageFields {
	if !l.UsageKnown {
		return 0
	}
	if l.Usage.Fields == 0 {
		// Legacy usage-v1 entries stored every token field when usage was known.
		return totalUsageFields | protocol.UsageCached | protocol.UsageCacheWrite | protocol.UsageReasoning
	}
	return l.Usage.Fields
}

func tokenValue(fields, field protocol.UsageFields, value int64) *int64 {
	if fields&field == 0 {
		return nil
	}
	return &value
}

func accountedTokens(u protocol.Usage, fields protocol.UsageFields) int64 {
	if fields&protocol.UsageTotal != 0 {
		return max(0, u.Total)
	}
	var total int64
	if fields&protocol.UsageInput != 0 {
		total += u.Input
	}
	if fields&protocol.UsageOutput != 0 {
		total += u.Output
	}
	return max(0, total)
}

// AccountedTokens returns the token count charged to a quota ledger.
func (l Entry) AccountedTokens() int64 {
	return accountedTokens(l.Usage, l.usageFields())
}

// AddUsage adds a new attempt to the observed usage of the request.
func AddUsage(aggregate, attempt protocol.Usage) protocol.Usage {
	fields := aggregate.Fields | attempt.Fields
	if fields&totalUsageFields != 0 {
		fields |= protocol.UsageTotal
	}
	return protocol.Usage{
		Input: aggregate.Input + attempt.Input, Output: aggregate.Output + attempt.Output,
		Cached: aggregate.Cached + attempt.Cached, CacheWrite: aggregate.CacheWrite + attempt.CacheWrite,
		Reasoning: aggregate.Reasoning + attempt.Reasoning,
		Total:     accountedTokens(aggregate, aggregate.Fields) + accountedTokens(attempt, attempt.Fields),
		Fields:    fields,
	}
}
