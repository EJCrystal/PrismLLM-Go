package usage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
)

// Only database writes are retried. The event carries the exact selected
// price, amount and admission windows. Replay never contacts the upstream.
type usageEvent struct {
	ID               string
	Log              requestlog.Entry
	Client, Upstream Lease
	QuotaOnly        bool
}

func journalDir() string {
	return filepath.Join(config.String("DURABLE_WRITE_DIRECTORY", "./data/compensation"), "usage-v1")
}

func journalKey(id string) string { return credential.Hash(id)[:16] }

func (e usageEvent) filename() string {
	return journalKey(e.Client.KeyID) + "-" + journalKey(e.Upstream.KeyID) + "-" + e.ID + ".usage"
}

func (s *Service) writeEvent(e usageEvent) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	sealed, nonce, err := s.vault.Seal(string(data), "usage-v1:"+e.filename())
	if err != nil {
		return err
	}
	dir := journalDir()
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, "event-*.tmp")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.WriteString(nonce + ":" + sealed)
	if err == nil {
		err = tmp.Sync()
	}
	closeErr := tmp.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(tmp.Name(), filepath.Join(dir, e.filename())); err != nil {
		return err
	}
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

func (s *Service) readEvent(name string) (usageEvent, error) {
	var e usageEvent
	data, err := os.ReadFile(filepath.Join(journalDir(), name))
	if err != nil {
		return e, err
	}
	nonce, body, _ := strings.Cut(string(data), ":")
	plain, err := s.vault.Open(body, nonce, "usage-v1:"+name)
	if err != nil {
		return e, err
	}
	if err = json.Unmarshal([]byte(plain), &e); err != nil {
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
		for _, lease := range []Lease{e.Client, e.Upstream} {
			if err = lease.settle(ctx, tx, e.Log.Usage.Total, e.Log.Cost); err != nil {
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
			logErr = err
		}
	}
	return id, quotaErr, logErr
}

func (s *Service) replayPending(ctx context.Context, keyID string) error {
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
		if keyID != "" && !strings.HasPrefix(name, key+"-") && !strings.Contains(name, "-"+key+"-") {
			continue
		}
		e, err := s.readEvent(name)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err == nil {
			if keyID != "" {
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
