package usage

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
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

func (e usageEvent) involves(keyID string) bool {
	return e.Client.KeyID == keyID || e.Upstream.KeyID == keyID || slices.ContainsFunc(e.Charges, func(c Charge) bool {
		return c.Lease.KeyID == keyID
	})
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
		tokens := e.Log.AccountedTokens()
		if err = e.Client.settle(ctx, tx, tokens, e.Log.Cost); err != nil {
			return 0, err
		}
		// The original journal format stored the final upstream lease.
		if err = e.Upstream.settle(ctx, tx, tokens, e.Log.Cost); err != nil {
			return 0, err
		}
		charges := slices.Clone(e.Charges)
		// Acquire upstream key row locks in the same order across concurrent failovers.
		slices.SortStableFunc(charges, func(a, b Charge) int { return cmp.Compare(a.Lease.KeyID, b.Lease.KeyID) })
		for _, charge := range charges {
			if err = charge.Lease.settle(ctx, tx, charge.Tokens, charge.Cost); err != nil {
				return 0, err
			}
		}
	}
	err = tx.Commit()
	if err == nil && logs {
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

func (s *Service) replayPending(ctx context.Context, keyID string) error {
	if keyID != "" {
		// Read memory first. Retries remove entries from memory only after
		// writing them to the journal or committing their quota transaction.
		if err := s.replayUnpersistedQuota(ctx, keyID); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(journalDir())
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	key := journalKey(keyID)
	var firstErr error
	for _, entry := range entries {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		name := entry.Name()
		if entry.IsDir() || !strings.HasSuffix(name, ".usage") {
			continue
		}
		direct := strings.HasPrefix(name, key+"-") || strings.Contains(name, "-"+key+"-")
		if keyID != "" && !direct && !strings.Contains(name, "-multi-") {
			continue
		}
		e, err := s.readEvent(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			if keyID != "" {
				if !e.involves(keyID) {
					continue
				}
				// A pending historical log does not block a new admission.
				_, err = s.apply(ctx, e, false)
			} else {
				_, qErr, lErr := s.persist(ctx, e)
				err = errors.Join(qErr, lErr)
			}
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
