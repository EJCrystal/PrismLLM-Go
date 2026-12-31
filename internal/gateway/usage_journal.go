package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Only database writes are retried. The event carries the exact selected
// price, amount and admission windows; replay never contacts the upstream.
type usageEvent struct {
	ID               string
	Log              requestLog
	Client, Upstream quotaLease
	QuotaOnly        bool
}

func journalDir() string {
	return filepath.Join(env("DURABLE_WRITE_DIRECTORY", "./data/compensation"), "usage-v1")
}
func journalKey(id string) string { return hashKey(id)[:16] }
func (e usageEvent) filename() string {
	return journalKey(e.Client.KeyID) + "-" + journalKey(e.Upstream.KeyID) + "-" + e.ID + ".usage"
}

func (s *Server) writeEvent(e usageEvent) error {
	data, err := json.Marshal(e)
	if err != nil {
		return err
	}
	sealed, nonce, err := s.seal(string(data), "usage-v1:"+e.filename())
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

func (s *Server) readEvent(name string) (usageEvent, error) {
	var e usageEvent
	data, err := os.ReadFile(filepath.Join(journalDir(), name))
	if err != nil {
		return e, err
	}
	nonce, body, _ := strings.Cut(string(data), ":")
	plain, err := s.open(body, nonce, "usage-v1:"+name)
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
func (s *Server) applyUsage(ctx context.Context, e usageEvent, logs bool) (int64, error) {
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
	result, err := tx.ExecContext(ctx, "insert into "+table+" (event_id,created_at) values ($1,$2) on conflict do nothing", e.ID, nowMS())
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
		id, err = e.Log.insert(ctx, tx)
		if err != nil {
			return 0, err
		}
	} else {
		for _, lease := range []quotaLease{e.Client, e.Upstream} {
			if err = lease.settle(ctx, tx, e.Log.Usage.Total, e.Log.Cost); err != nil {
				return 0, err
			}
		}
	}
	err = tx.Commit()
	if err == nil && logs {
		s.logs.Add(1)
	}
	return id, err
}

func (s *Server) persistUsage(ctx context.Context, e usageEvent) (int64, error, error) {
	_, quotaErr := s.applyUsage(ctx, e, false)
	var id int64
	var logErr error
	if !e.QuotaOnly {
		id, logErr = s.applyUsage(ctx, e, true)
	}
	if quotaErr == nil && logErr == nil {
		if err := os.Remove(filepath.Join(journalDir(), e.filename())); err != nil && !errors.Is(err, os.ErrNotExist) {
			logErr = err
		}
	}
	return id, quotaErr, logErr
}

func (s *Server) finishUsage(ctx context.Context, l requestLog, client, upstream quotaLease) (int64, error) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	s.prepareLog(ctx, &l)
	event := usageEvent{ID: newID(), Log: l, Client: client, Upstream: upstream}
	journalErr := s.writeEvent(event)
	if journalErr != nil {
		log.Printf("usage journal unavailable, writing directly: %v", journalErr)
	}
	id, quotaErr, logErr := s.persistUsage(ctx, event)
	if logErr != nil && journalErr != nil {
		s.dropped.Add(1)
	}
	return id, errors.Join(quotaErr, logErr)
}

func (s *Server) replayPending(ctx context.Context, keyID string) error {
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
				_, err = s.applyUsage(ctx, e, false)
			} else {
				_, qErr, lErr := s.persistUsage(ctx, e)
				err = errors.Join(qErr, lErr)
			}
		}
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}
