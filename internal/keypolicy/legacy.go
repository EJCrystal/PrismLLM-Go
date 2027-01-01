package keypolicy

import (
	"context"
	"encoding/json"
	"errors"
	"time"
)

// legacyOutcome matches the outcome variant of Kotlin's DurableWritePayload.
// The envelope ID identifies the file. Only outcomeReceiptId deduplicates the
// counter update, so the original ID must survive retries and process restarts.
type legacyOutcome struct {
	Kind, OutcomeReceiptID, ChannelID, KeyID, RequestID   string
	CreatedAt, ExpectedStateVersion                       int64
	ProbeChannelID, ProbeKeyID                            string
	ProbeStateVersion, ProbeUntil                         *int64
	SignalType, SignalMessage, ResponseBody, UpstreamCode string
	HTTPStatus                                            *int
}

// ReplayLegacy applies one decrypted Kotlin outcome using the same receipt,
// ownership checks and atomic state transition as a native outcome.
func (s *Service) ReplayLegacy(ctx context.Context, payload json.RawMessage) error {
	var old legacyOutcome
	if err := json.Unmarshal(payload, &old); err != nil {
		return err
	}
	if old.Kind != "outcome" || old.OutcomeReceiptID == "" || old.ChannelID == "" || old.KeyID == "" {
		return errors.New("invalid legacy key outcome identity")
	}
	event := outcomeEvent{
		ID: old.OutcomeReceiptID, ChannelID: old.ChannelID, KeyID: old.KeyID, RequestID: old.RequestID,
		ObservedAt: old.CreatedAt, StateVersion: old.ExpectedStateVersion, ProbeUntil: old.ProbeUntil, legacy: true,
	}
	switch old.SignalType {
	case "success":
		event.Signal = outcomeSignal{}
	case "ignored":
		// An ignored probe releases its lease without establishing success.
		event.Signal = outcomeSignal{ErrorCode: "ignored"}
	case "response":
		if old.HTTPStatus == nil {
			return errors.New("missing legacy key outcome status")
		}
		event.Signal = outcomeSignal{ErrorCode: "upstream_error", HTTPStatus: *old.HTTPStatus, Body: old.ResponseBody, UpstreamCode: old.UpstreamCode}
	case "transport":
		event.Signal = outcomeSignal{ErrorCode: "upstream_unreachable", Body: old.SignalMessage}
	default:
		return errors.New("unknown legacy key outcome signal")
	}
	if old.ProbeUntil != nil {
		if old.ProbeStateVersion == nil || old.ProbeChannelID == "" || old.ProbeKeyID == "" {
			return errors.New("incomplete legacy probe lease")
		}
		if old.ProbeKeyID != old.KeyID || old.ProbeChannelID != old.ChannelID {
			// A stale probe is acknowledged without touching the current owner.
			_, err := s.db.ExecContext(ctx, `insert into durable_key_outcome_receipts(event_id,created_at)
				values($1,$2) on conflict do nothing`, event.ID, time.Now().UnixMilli())
			return err
		}
		event.StateVersion = *old.ProbeStateVersion
	}
	return s.confirmOutcome(ctx, event)
}
