package requestlog

import (
	"testing"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
)

func TestAttemptBillingAndRequestUsage(t *testing.T) {
	rates := priceRates{Input: "1", Output: "2"}
	entry := Entry{UsageKnown: true, Usage: protocol.Usage{
		Input: 7, Total: 7, Fields: protocol.UsageInput,
	}}
	for _, mode := range []string{"token", "volume", "graduated"} {
		t.Run(mode, func(t *testing.T) {
			entry := entry
			entry.Price = &Price{Currency: "USD", Mode: mode, Tiers: []priceTier{{priceRates: rates}}, priceRates: rates}
			bill := entry.BillAttempt(true)
			if bill.InputTokens == nil || *bill.InputTokens != 7 || bill.OutputTokens != nil || bill.TotalTokens != nil || bill.CostUSD != nil {
				t.Fatalf("partial usage bill: %+v", bill)
			}
			entry.Usage.Fields |= protocol.UsageOutput
			bill = entry.BillAttempt(true)
			if bill.OutputTokens == nil || *bill.OutputTokens != 0 || bill.CostUSD == nil || *bill.CostUSD != "0.00000700" {
				t.Fatalf("bill with explicit zero output: %+v", bill)
			}
		})
	}
	negative := Entry{UsageKnown: true, Usage: protocol.Usage{Total: -5, Fields: protocol.UsageTotal}}
	if bill := negative.BillAttempt(false); bill.TotalTokens == nil || *bill.TotalTokens != -5 {
		t.Fatalf("attempt billing lost raw total: %+v", bill)
	}
	if got := negative.AccountedTokens(); got != 0 {
		t.Fatalf("negative total settled as %d", got)
	}
	if got := entry.AccountedTokens(); got != 7 {
		t.Fatalf("partial usage settled as %d", got)
	}
	aggregate := AddUsage(AddUsage(protocol.Usage{}, negative.Usage), entry.Usage)
	want := protocol.Usage{Input: 7, Total: 7, Fields: protocol.UsageInput | protocol.UsageTotal}
	if aggregate != want {
		t.Fatalf("aggregate = %+v, want %+v", aggregate, want)
	}
	cachedOnly := protocol.Usage{Cached: 3, Fields: protocol.UsageCached}
	if got := AddUsage(protocol.Usage{}, cachedOnly); got != cachedOnly {
		t.Fatalf("cache-only usage acquired a total: %+v", got)
	}
}
