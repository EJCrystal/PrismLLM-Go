package keypolicy

import (
	"context"
	"fmt"
	"time"
)

// RecoveredKey identifies a credential whose cooldown can be cleared after commit.
type RecoveredKey struct {
	ChannelID, KeyID string
}

// RecoverExpired reactivates expired temporary keys without taking over an
// in-flight probe or discarding outcomes awaiting durable confirmation.
func (s *Service) RecoverExpired(ctx context.Context, at time.Time) ([]RecoveredKey, error) {
	now := at.UnixMilli()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	rows, err := tx.QueryContext(ctx, `select k.id,k.channel_id,k.name,c.name
  from channel_keys k join channels c on c.id=k.channel_id
  where k.state='AUTO_TEMPORARY' and k.auto_disable_until <= $1
    and (k.probe_until is null or k.probe_until <= $1)
  order by k.id for update of k skip locked`, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type expiredKey struct {
		RecoveredKey
		keyName, channelName string
	}
	var expired []expiredKey
	for rows.Next() {
		var key expiredKey
		if err := rows.Scan(&key.KeyID, &key.ChannelID, &key.keyName, &key.channelName); err != nil {
			return nil, err
		}
		expired = append(expired, key)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	var recovered []RecoveredKey
	for _, key := range expired {
		release := s.journal.tryWriter(key.KeyID)
		if release == nil {
			continue
		}
		defer release()
		if s.Pending(key.KeyID) {
			continue
		}
		event := outcomeEvent{ChannelID: key.ChannelID, KeyID: key.KeyID, ObservedAt: now, RequestID: fmt.Sprintf("cleanup-%d", now)}
		details := fields{"previousState": "AUTO_TEMPORARY", "reason": "expired"}
		if err := changeOutcomeState(ctx, tx, event, "AUTO_TEMPORARY", "ACTIVE", "expired", nil,
			"channel_key.auto_recover", key.channelName, key.keyName, details); err != nil {
			return nil, err
		}
		recovered = append(recovered, key.RecoveredKey)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return recovered, nil
}
