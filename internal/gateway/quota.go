package gateway

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	_ "time/tzdata"
)

// The period is the local reset date's epoch day, as in the original ledger.
// Resolve gaps forward and repeated times to the first occurrence (java.time).
func dailyWindow(now time.Time, timezone, clock string) (int64, time.Time, error) {
	timezone, clock = strings.TrimSpace(timezone), strings.TrimSpace(clock)
	if timezone == "" {
		timezone = "UTC"
	}
	if clock == "" {
		clock = "00:00"
	}
	zone, err := time.LoadLocation(timezone)
	if err != nil || len(timezone) > 64 || timezone == "Local" {
		return 0, time.Time{}, errors.New("每日重置时区无效")
	}
	t, err := time.Parse("15:04", clock)
	if err != nil || len(clock) != 5 {
		return 0, time.Time{}, errors.New("每日重置时间必须是 HH:mm 格式")
	}
	y, m, d := now.In(zone).Date()
	date := time.Date(y, m, d, 0, 0, 0, 0, time.UTC)
	boundary := func(day time.Time) time.Time {
		wall := day.Add(time.Duration(t.Hour()*60+t.Minute()) * time.Minute)
		_, before := wall.Add(-36 * time.Hour).In(zone).Zone()
		candidate := wall.Add(-time.Duration(before) * time.Second)
		_, current := candidate.In(zone).Zone()
		if current != before {
			other := wall.Add(-time.Duration(current) * time.Second)
			_, actual := other.In(zone).Zone()
			if actual == current {
				return other
			}
		}
		return candidate
	}
	for boundary(date).After(now) {
		date = date.AddDate(0, 0, -1)
	}
	next := date.AddDate(0, 0, 1)
	for !boundary(next).After(now) {
		next = next.AddDate(0, 0, 1)
	}
	return date.Unix() / 86400, boundary(next), nil
}

type quotaLease struct {
	KeyID            string
	Channel          bool
	Period, Revision int64
	ResetAt          time.Time
	Blocked          bool
	Reason           string
}

func (l quotaLease) ledger() (table, column string) {
	if l.Channel {
		return "channel_key_daily_usage", "channel_key_id"
	}
	return "client_key_quota_usage", "client_key_id"
}

func (s *Server) reserveDaily(ctx context.Context, keyID string, channel bool) (quotaLease, error) {
	l := quotaLease{KeyID: keyID, Channel: channel}
	if err := s.replayPending(ctx, keyID); err != nil {
		return l, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return l, err
	}
	defer tx.Rollback()
	// Serialize configuration changes with the quota check. Admission and
	// completion keep using this generation even when the reset time changes.
	query := `select quota_reset_revision,coalesce(daily_reset_timezone,''),coalesce(daily_reset_time,''),
        daily_request_limit, daily_token_limit, daily_usd_limit::text,true from client_keys where id=$1 for update`
	if channel {
		query = `select k.quota_reset_revision,coalesce(r.daily_reset_timezone,''),coalesce(r.daily_reset_time,''),
        r.daily_request_limit,r.daily_token_limit,r.daily_usd_limit::text,coalesce(r.enabled,false)
        from channel_keys k left join channel_key_rate_limits r on r.key_id=k.id where k.id=$1 for update of k`
	}
	var zone, clock string
	var limit, tokens *int64
	var cost *string
	var enabled bool
	err = tx.QueryRowContext(ctx, query, keyID).Scan(&l.Revision, &zone, &clock, &limit, &tokens, &cost, &enabled)
	if err != nil {
		return l, err
	}
	l.Period, l.ResetAt, err = dailyWindow(time.Now(), zone, clock)
	if err != nil {
		return l, err
	}
	if !enabled || (limit == nil && tokens == nil && cost == nil) {
		if channel {
			l.KeyID = ""
		}
		return l, nil
	}
	table, key := l.ledger()
	// Currency comparisons stay in PostgreSQL's decimal domain.
	check := fmt.Sprintf(`select case
        when coalesce(tokens,0)>=$4 then 'daily_token_quota_exceeded'
        when coalesce(usd_cost,0)>=$5 then 'daily_cost_quota_exceeded'
        when coalesce(requests,0)>=$6 then 'daily_request_quota_exceeded'
        else '' end from (values(1)) v(i) left join %s on %s=$1 and reset_revision=$2 and period=$3`, table, key)
	err = tx.QueryRowContext(ctx, check, keyID, l.Revision, l.Period, tokens, cost, limit).Scan(&l.Reason)
	if err != nil {
		return l, err
	}
	l.Blocked = l.Reason != ""
	if !l.Blocked && limit != nil {
		reserve := fmt.Sprintf(`insert into %s as u (%s,reset_revision,period,requests) values ($1,$2,$3,1)
            on conflict (%s,reset_revision,period) do update set requests=u.requests+1 where u.requests<$4 returning requests`, table, key, key)
		var count int64
		err = tx.QueryRowContext(ctx, reserve, keyID, l.Revision, l.Period, limit).Scan(&count)
		if errors.Is(err, sql.ErrNoRows) {
			l.Blocked = true
			l.Reason = "daily_request_quota_exceeded"
		} else if err != nil {
			return l, err
		}
	}
	if channel && l.Blocked {
		if err := l.disableExhausted(ctx, tx); err != nil {
			return l, err
		}
	}
	return l, tx.Commit()
}

func (l quotaLease) settle(ctx context.Context, tx *sql.Tx, tokens int64, cost string) error {
	if l.KeyID == "" || l.Blocked {
		return nil
	}
	table, key := l.ledger()
	source := "client_keys"
	if l.Channel {
		source = "channel_keys"
	}
	// Deleting a credential also deletes its ledger. Late or retried events
	// must still be able to settle the other ledger and write the log.
	var id string
	err := tx.QueryRowContext(ctx, "select id from "+source+" where id=$1 for update", l.KeyID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if tokens > 0 || cost != "" {
		if cost == "" {
			cost = "0"
		}
		query := fmt.Sprintf(`insert into %s as u (%s,reset_revision,period,tokens,usd_cost) values ($1,$2,$3,$4,$5)
            on conflict (%s,reset_revision,period) do update set tokens=u.tokens+excluded.tokens, usd_cost=u.usd_cost+excluded.usd_cost`, table, key, key)
		if _, err := tx.ExecContext(ctx, query, l.KeyID, l.Revision, l.Period, max(0, tokens), cost); err != nil {
			return err
		}
	}
	if l.Channel {
		return l.disableExhausted(ctx, tx)
	}
	return nil
}

func (l quotaLease) disableExhausted(ctx context.Context, tx *sql.Tx) error {
	if !l.ResetAt.After(time.Now()) {
		return nil
	}
	result, err := tx.ExecContext(ctx, `update channel_keys k set state='AUTO_TEMPORARY',auto_disabled_at=$4,auto_disable_until=$5,
        probe_until=null,state_version=state_version+1,updated_at=$4,
        auto_disable_reason=case when coalesce(u.tokens,0)>=r.daily_token_limit then 'daily_token_limit'
        when coalesce(u.usd_cost,0)>=r.daily_usd_limit then 'daily_usd_limit' else 'daily_request_limit' end
        from channel_key_rate_limits r left join channel_key_daily_usage u on u.channel_key_id=r.key_id and u.reset_revision=$2 and u.period=$3
        where k.id=$1 and r.key_id=k.id and k.quota_reset_revision=$2 and k.state='ACTIVE' and r.enabled and
        (coalesce(u.tokens,0)>=r.daily_token_limit or coalesce(u.usd_cost,0)>=r.daily_usd_limit or coalesce(u.requests,0)>=r.daily_request_limit)`,
		l.KeyID, l.Revision, l.Period, nowMS(), l.ResetAt.UnixMilli())
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return err
	}
	return notifyKeyChange(ctx, tx, l.KeyID, "ACTIVE", "")
}
