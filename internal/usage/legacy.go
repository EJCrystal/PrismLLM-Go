package usage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
)

// legacyRequest models the request variant of Kotlin's DurableWritePayload.
// Older events contain a single channel lease with the request's total usage.
type legacyRequest struct {
	Kind, QuotaReceiptID, LogReceiptID                              string
	ClientKeyID                                                     string
	Period                                                          *int64
	QuotaRevision, Tokens                                           int64
	USDCost                                                         string
	RequestLog                                                      json.RawMessage
	ChannelQuotaChannelID, ChannelQuotaKeyID, ChannelQuotaReceiptID string
	ChannelQuotaPeriod                                              *int64
	ChannelQuotaRevision                                            int64
	ChannelQuotaCharges                                             []legacyCharge
}

type legacyCharge struct {
	ChannelID, ChannelKeyID, ReceiptID string
	Period                             *int64
	ResetRevision, Tokens              int64
	USDCost                            string
}

// ReplayLegacy applies a decrypted Kotlin request event. Each independent
// transaction uses the original receipt so partially completed events may be
// retried across restarts. The caller can retire the file on a nil result.
func (s *Service) ReplayLegacy(ctx context.Context, payload json.RawMessage) error {
	var event legacyRequest
	if err := json.Unmarshal(payload, &event); err != nil {
		return err
	}
	if event.Kind != "request" || event.LogReceiptID == "" {
		return errors.New("invalid legacy request event")
	}
	entry, err := requestlog.DecodeLegacy(event.RequestLog)
	if err != nil {
		return err
	}
	_, result := s.apply(ctx, usageEvent{ID: event.LogReceiptID, Log: entry}, true)
	if event.ClientKeyID != "" {
		lease := Lease{KeyID: event.ClientKeyID, Revision: event.QuotaRevision}
		err := s.replayLegacyCharge(ctx, event.QuotaReceiptID, lease, event.Period, event.Tokens, event.USDCost)
		result = errors.Join(result, err)
	}
	charges := event.ChannelQuotaCharges
	if len(charges) == 0 && event.ChannelQuotaKeyID != "" {
		charges = []legacyCharge{{ChannelID: event.ChannelQuotaChannelID, ChannelKeyID: event.ChannelQuotaKeyID,
			ReceiptID: event.ChannelQuotaReceiptID, Period: event.ChannelQuotaPeriod, ResetRevision: event.ChannelQuotaRevision,
			Tokens: event.Tokens, USDCost: event.USDCost}}
	}
	for _, charge := range charges {
		if charge.ChannelID == "" || charge.ChannelKeyID == "" {
			result = errors.Join(result, errors.New("incomplete legacy channel charge"))
			continue
		}
		lease := Lease{KeyID: charge.ChannelKeyID, Channel: true, Revision: charge.ResetRevision}
		err := s.replayLegacyCharge(ctx, charge.ReceiptID, lease, charge.Period, charge.Tokens, charge.USDCost)
		result = errors.Join(result, err)
	}
	return result
}

// replayLegacyCharge never substitutes today's quota period for a recorded
// one. Only a current channel window may trigger a temporary disable.
func (s *Service) replayLegacyCharge(ctx context.Context, receipt string, lease Lease, period *int64, tokens int64, cost string) error {
	if cost == "" {
		cost = "0"
	}
	if !requestlog.ValidPriceNumber(cost) {
		return errors.New("invalid legacy quota amount")
	}
	if tokens <= 0 && strings.Trim(cost, "0.") == "" {
		return nil
	}
	if receipt == "" || period == nil {
		return errors.New("missing legacy quota receipt or period")
	}
	lease.Period = *period
	if lease.Channel {
		var zone, clock string
		err := s.db.QueryRowContext(ctx, `select coalesce(daily_reset_timezone,''),coalesce(daily_reset_time,'')
			from channel_key_rate_limits where key_id=$1 and enabled`, lease.KeyID).Scan(&zone, &clock)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if err == nil {
			current, resetAt, err := config.DailyWindow(time.Now(), zone, clock)
			if err != nil {
				return err
			}
			if current == lease.Period {
				lease.ResetAt = resetAt
			}
		}
	}
	charge := Charge{Lease: lease, Tokens: tokens, Cost: cost}
	_, err := s.apply(ctx, usageEvent{ID: receipt, Charges: []Charge{charge}}, false)
	return err
}
