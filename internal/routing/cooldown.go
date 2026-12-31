package routing

import (
	"context"
	"database/sql"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
)

// Cooldown marks a temporarily unavailable channel, credential or upstream model.
type Cooldown struct {
	Until  int64
	Reason string
}

func keyRef(channelID, keyID string) string { return "key:" + channelID + ":" + keyID }

func candidateID(channelID, keyID, model string) string {
	return "kc:" + channelID + ":" + keyID + ":" + model
}

// EffectiveCooldown selects the longest active cooldown across all three scopes.
// Prefer a non-empty explanation when two scopes have the same deadline.
func EffectiveCooldown(active map[string]Cooldown, now int64, channelID, keyID, model string) (Cooldown, string) {
	var chosen Cooldown
	var scope string
	for _, item := range []struct{ key, scope string }{
		{"ch:" + channelID, "channel"},
		{keyRef(channelID, keyID), "key"},
		{candidateID(channelID, keyID, model), "candidate"},
	} {
		state := active[item.key]
		if state.Until <= now {
			continue
		}
		suppliesReason := state.Until == chosen.Until && chosen.Reason == "" && state.Reason != ""
		if state.Until > chosen.Until || suppliesReason {
			chosen, scope = state, item.scope
		}
	}
	return chosen, scope
}

// Cooldowns returns a snapshot of unexpired cooldowns for scheduling and health reports.
func Cooldowns(ctx context.Context, db *sql.DB) (map[string]Cooldown, error) {
	rows, err := db.QueryContext(ctx, "select state_key,cooldown_until,coalesce(reason,'') from cooldown_state where cooldown_until>$1",
		time.Now().UnixMilli())
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	values := map[string]Cooldown{}
	for rows.Next() {
		var k string
		var value Cooldown
		if err = rows.Scan(&k, &value.Until, &value.Reason); err != nil {
			return nil, err
		}
		values[k] = value
	}
	return values, rows.Err()
}

// ClearCooldown removes a cooldown and any narrower cooldowns under its scope.
func ClearCooldown(ctx context.Context, db *sql.DB, channel, key, model string) error {
	prefix := "kc:" + channel + ":"
	keyPrefix := "key:" + channel + ":"
	switch {
	case model != "":
		_, err := db.ExecContext(ctx, "delete from cooldown_state where state_key=$1", prefix+key+":"+model)
		return err
	case key != "":
		_, err := db.ExecContext(ctx, "delete from cooldown_state where state_key=$1 or starts_with(state_key,$2)", keyPrefix+key, prefix+key+":")
		return err
	default:
		_, err := db.ExecContext(ctx, "delete from cooldown_state where state_key=$1 or starts_with(state_key,$2) or starts_with(state_key,$3)",
			"ch:"+channel, keyPrefix, prefix)
		return err
	}
}

// RecordCooldown handles success, authentication failure, rate limiting and transient upstream failures.
func (rt *Router) RecordCooldown(ctx context.Context, c Candidate, a requestlog.Attempt, retry int) error {
	if a.ErrorCode == "" {
		_, err := rt.db.ExecContext(ctx, "delete from cooldown_state where state_key in ($1,$2,$3) and updated_at<=$4",
			c.ID(), c.KeyRef(), "ch:"+c.Channel.ID, time.Now().UnixMilli()-a.ElapsedMs)
		return err
	}
	if a.Outcome() == "EXCLUDED" || !a.Retryable {
		return nil
	}
	var id, reason string
	var duration, capMS int
	switch a.Status() {
	case 401, 403:
		id = c.KeyRef()
		reason = "auth_failure"
		duration = config.Int("COOLDOWN_AUTH_FAILURE_MS", 600000)
	case 429:
		id = c.ID()
		reason = "rate_limited"
		duration = retry * 1000
		if duration <= 0 {
			duration = config.Int("COOLDOWN_RATE_LIMIT_DEFAULT_MS", 30000)
		}
		duration = min(duration, config.Int("COOLDOWN_RATE_LIMIT_MAX_MS", 60000))
	default:
		if a.Status() < 500 {
			return nil
		}
		id = "ch:" + c.Channel.ID
		reason = "transient"
		duration = config.Int("COOLDOWN_TRANSIENT_BASE_MS", 30000)
		capMS = config.Int("COOLDOWN_TRANSIENT_MAX_MS", 600000)
	}
	_, err := rt.db.ExecContext(ctx, `insert into cooldown_state as cd(state_key,consecutive_failures,cooldown_until,updated_at,reason)
        values($1,1,$2::bigint+$3::bigint,$2,$4)
        on conflict(state_key) do update set consecutive_failures=cd.consecutive_failures+1,updated_at=$2,reason=$4,
            cooldown_until=$2::bigint+case when $5::bigint>0
            then least($5::bigint,$3::bigint<<least(cd.consecutive_failures,20)) else $3::bigint end`,
		id, time.Now().UnixMilli(), duration, reason, capMS)
	return err
}
