package usage

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/config"
)

type QuotaTarget struct {
	ID      string
	Channel bool
	Limits  channel.Limits
}

type quotaWindow struct {
	id               string
	channel          bool
	period, revision int64
}

func window(l Lease) quotaWindow {
	return quotaWindow{l.KeyID, l.Channel, l.Period, l.Revision}
}

// Preview reports blocks for saved quota policies without settling or reserving usage.
func (s *Service) Preview(ctx context.Context, targets []QuotaTarget, now time.Time) (map[string]string, error) {
	pending := map[quotaWindow]bool{}
	windows := make(map[string]quotaWindow, len(targets))
	for _, target := range targets {
		l := target.Limits
		if target.Channel && !l.Active || l.DailyRequestLimit == nil && l.DailyTokenLimit == nil && l.DailyUSDLimit == nil {
			continue
		}
		period, _, err := config.DailyWindow(now, l.DailyResetTimezone, l.DailyResetTime)
		if err != nil {
			return nil, err
		}
		w := quotaWindow{target.ID, target.Channel, period, l.ResetRevision}
		windows[target.ID] = w
		if l.DailyTokenLimit != nil || l.DailyUSDLimit != nil {
			pending[w] = true
		}
	}
	blocked, err := s.pendingQuota(ctx, pending)
	if err != nil {
		return nil, err
	}
	for _, upstream := range []bool{false, true} {
		var ids []string
		var revisions, periods []int64
		var requests, tokens []*int64
		var costs []*string
		for _, target := range targets {
			w, configured := windows[target.ID]
			if !configured || target.Channel != upstream || blocked[target.ID] != "" {
				continue
			}
			ids = append(ids, w.id)
			revisions = append(revisions, w.revision)
			periods = append(periods, w.period)
			requests = append(requests, target.Limits.DailyRequestLimit)
			tokens = append(tokens, target.Limits.DailyTokenLimit)
			costs = append(costs, target.Limits.DailyUSDLimit)
		}
		if len(ids) == 0 {
			continue
		}
		table, key := (Lease{Channel: upstream}).ledger()
		query := fmt.Sprintf(`select p.id, case
			when $7 and coalesce(u.requests,0)>=p.requests then 'daily_request_quota_exceeded'
			when coalesce(u.tokens,0)>=p.tokens then 'daily_token_quota_exceeded'
			when coalesce(u.requests,0)>=p.requests then 'daily_request_quota_exceeded'
			when coalesce(u.usd_cost,0)>=p.cost::numeric then 'daily_cost_quota_exceeded'
			else '' end
			from unnest($1::text[],$2::bigint[],$3::bigint[],$4::bigint[],$5::bigint[],$6::text[])
			as p(id,revision,period,requests,tokens,cost) left join %s u
			on u.%s=p.id and u.reset_revision=p.revision and u.period=p.period`, table, key)
		rows, err := s.db.QueryContext(ctx, query, ids, revisions, periods, requests, tokens, costs, upstream)
		if err != nil {
			return nil, err
		}
		for rows.Next() {
			var id, reason string
			if err := rows.Scan(&id, &reason); err != nil {
				rows.Close()
				return nil, err
			}
			if reason != "" {
				blocked[id] = reason
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, err
		}
	}
	return blocked, nil
}

// Snapshot pending quota windows before reading their ledger. A persisted
// receipt means the event can still be waiting for its log without blocking quota.
func (s *Service) pendingQuota(ctx context.Context, windows map[quotaWindow]bool) (map[string]string, error) {
	blocked := map[string]string{}
	if len(windows) == 0 {
		return blocked, nil
	}
	hashes := map[string]bool{}
	for w := range windows {
		hashes[journalKey(w.id)] = true
	}
	events := map[string][]string{}
	add := func(e usageEvent) {
		for _, l := range []Lease{e.Client, e.Upstream} {
			if windows[window(l)] && !l.Blocked {
				events[e.ID] = append(events[e.ID], l.KeyID)
			}
		}
		for _, c := range e.Charges {
			if windows[window(c.Lease)] && !c.Lease.Blocked {
				events[e.ID] = append(events[e.ID], c.Lease.KeyID)
			}
		}
	}
	s.journal.memory.Range(func(_, value any) bool {
		add(value.(usageEvent))
		return ctx.Err() == nil
	})
	entries, err := os.ReadDir(journalDir())
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, entry := range entries {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".usage") {
			continue
		}
		clientHash, rest, _ := strings.Cut(name, "-")
		upstreamHash, _, _ := strings.Cut(rest, "-")
		if !hashes[clientHash] && !hashes[upstreamHash] && upstreamHash != "multi" {
			continue
		}
		e, err := s.readEvent(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		add(e)
	}
	if len(events) == 0 {
		return blocked, nil
	}
	ids := make([]string, 0, len(events))
	for id := range events {
		ids = append(ids, id)
	}
	rows, err := s.db.QueryContext(ctx, `select p.id from unnest($1::text[]) as p(id)
		where not exists (select 1 from durable_quota_receipts r where r.event_id=p.id)`, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		for _, key := range events[id] {
			blocked[key] = "quota_pending"
		}
	}
	return blocked, rows.Err()
}
