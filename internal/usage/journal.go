package usage

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/durable"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
)

// Only database writes are retried. The event carries the exact selected
// price, amount and admission windows. Replay never contacts the upstream.
type usageEvent struct {
	ID               string
	Log              requestlog.Entry
	Client, Upstream Lease
	Charges          []Charge `json:",omitempty"`
	QuotaOnly        bool
}

func journalDir() string {
	return filepath.Join(durable.Directory(), "usage-v1")
}

func journalKey(id string) string { return credential.Hash(id)[:16] }

func (e usageEvent) filename() string {
	upstream := journalKey(e.Upstream.KeyID)
	if len(e.Charges) > 0 {
		upstream = "multi"
	}
	return journalKey(e.Client.KeyID) + "-" + upstream + "-" + e.ID + ".usage"
}

// journalCharge identifies one charge within an immutable usage-v1 event.
type journalCharge struct {
	Charge
	eventID, receiptID string
}

// quotaCharges assigns stable ordinals before sorting. The original client and
// upstream fields always occupy slots 0 and 1, even in multi-attempt events.
func (e usageEvent) quotaCharges() []journalCharge {
	charges := make([]journalCharge, 0, len(e.Charges)+2)
	add := func(i int, c Charge) {
		if c.Lease.KeyID == "" || c.Lease.Blocked {
			return
		}
		// The prefix distinguishes partial receipts from legacy event UUIDs.
		id := "q:" + credential.Hash(fmt.Sprintf("%s:%d", e.ID, i))[:32]
		charges = append(charges, journalCharge{c, e.ID, id})
	}
	tokens := e.Log.AccountedTokens()
	add(0, Charge{e.Client, tokens, e.Log.Cost})
	add(1, Charge{e.Upstream, tokens, e.Log.Cost})
	for i, c := range e.Charges {
		add(i+2, c)
	}
	return charges
}

// replayWindow runs inside Reserve's credential lock. A receipt is durable only
// if its charge commits alongside it. Unrelated attempts remain for the worker.
func (s *Service) replayWindow(ctx context.Context, tx *sql.Tx, w quotaWindow) error {
	charges, err := s.matchingCharges(ctx, map[quotaWindow]bool{w: true})
	if err != nil || len(charges) == 0 {
		return err
	}
	_, err = tx.ExecContext(ctx, "set local statement_timeout='3s'")
	if err != nil {
		return err
	}
	for _, charge := range charges {
		result, err := tx.ExecContext(ctx, `insert into durable_quota_receipts(event_id,created_at)
			select $1,$2 where not exists (select 1 from durable_quota_receipts where event_id=$3)
			on conflict do nothing`, charge.receiptID, time.Now().UnixMilli(), charge.eventID)
		if err != nil {
			return err
		}
		n, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if n > 0 {
			if err := charge.addUsage(ctx, tx); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) writeEvent(e usageEvent) error {
	name := e.filename()
	return durable.Write(journalDir(), name, "usage-v1:"+name, s.vault, e)
}

func (s *Service) readEvent(name string) (usageEvent, error) {
	var e usageEvent
	if err := durable.Read(journalDir(), name, "usage-v1:"+name, s.vault, &e); err != nil {
		return e, err
	}
	if e.filename() != name {
		return e, errors.New("invalid usage journal event")
	}
	return e, nil
}

// A receipt and its writes always commit together. A database disconnect
// during commit or a crash before unlinking the event is safe to retry.
func (s *Service) apply(ctx context.Context, e usageEvent, logs bool) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, "set local statement_timeout='3s'"); err != nil {
		return 0, err
	}
	table := "durable_quota_receipts"
	if logs {
		table = "durable_request_log_receipts"
	}
	result, err := tx.ExecContext(ctx, "insert into "+table+" (event_id,created_at) values ($1,$2) on conflict do nothing", e.ID, time.Now().UnixMilli())
	if err != nil {
		return 0, err
	}
	var id int64
	if n, _ := result.RowsAffected(); n == 0 {
		if logs {
			err = tx.QueryRowContext(ctx, "select id from request_logs where request_id=$1 order by id desc limit 1", e.Log.RequestID).Scan(&id)
		}
		if errors.Is(err, sql.ErrNoRows) {
			err = nil
		}
		return id, err
	}
	if logs {
		id, err = e.Log.Insert(ctx, tx)
		if err != nil {
			return 0, err
		}
	} else {
		charges := e.quotaCharges()
		// Lock client keys before upstream keys, then order by ID across failovers.
		slices.SortStableFunc(charges, func(a, b journalCharge) int {
			if a.Lease.Channel != b.Lease.Channel {
				if a.Lease.Channel {
					return 1
				}
				return -1
			}
			return cmp.Compare(a.Lease.KeyID, b.Lease.KeyID)
		})
		for _, charge := range charges {
			if err = charge.settle(ctx, tx); err != nil {
				return 0, err
			}
		}
	}
	err = tx.Commit()
	if err == nil && logs && s.onLog != nil {
		s.onLog()
	}
	return id, err
}

func (s *Service) persist(ctx context.Context, e usageEvent) (int64, error, error) {
	_, quotaErr := s.apply(ctx, e, false)
	var id int64
	var logErr error
	if !e.QuotaOnly {
		id, logErr = s.apply(ctx, e, true)
	}
	if quotaErr == nil && logErr == nil {
		if err := os.Remove(filepath.Join(journalDir(), e.filename())); err != nil && !errors.Is(err, os.ErrNotExist) {
			log.Printf("usage journal cleanup failed: %T", err)
		}
	}
	return id, quotaErr, logErr
}

func (s *Service) replayPending(ctx context.Context) error {
	entries, err := os.ReadDir(journalDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var firstErr error
	for _, entry := range entries {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".usage") {
			continue
		}
		e, err := s.readEvent(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			_, qErr, lErr := s.persist(ctx, e)
			err = errors.Join(qErr, lErr)
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
