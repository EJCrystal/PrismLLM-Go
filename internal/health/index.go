package health

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
)

// IndexHistorical backfills attempts for logs created before the index existed.
// Each row commits independently so interrupted work can resume on restart.
func (s *Service) IndexHistorical(ctx context.Context) {
	for ctx.Err() == nil {
		var ids []int64
		var raw []byte
		err := s.db.QueryRowContext(ctx, `select array_to_json(array(select id from request_logs where not health_indexed and created_at >= $1
            order by created_at desc,id desc limit 250))`, time.Now().UnixMilli()-30*dayMillis).Scan(&raw)
		if err == nil {
			err = json.Unmarshal(raw, &ids)
		}
		if err == nil && len(ids) == 0 {
			return
		}
		for _, id := range ids {
			if ctx.Err() != nil {
				return
			}
			if e := s.indexLog(ctx, id); e != nil {
				err = e
			}
		}
		pause := 250 * time.Millisecond
		if err != nil {
			log.Printf("channel health indexing paused: %T", err)
			pause = 30 * time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(pause):
		}
	}
}

func (s *Service) indexLog(ctx context.Context, id int64) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var raw []byte
	var stream *bool
	var output *int64
	var at int64
	err = tx.QueryRowContext(ctx, `select coalesce(attempts_json,'[]'),stream,case when usage_known then output_tokens end,created_at
      from request_logs where id=$1 and not health_indexed for update`, id).Scan(&raw, &stream, &output, &at)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	var attempts []requestlog.Attempt
	if json.Unmarshal(raw, &attempts) != nil {
		attempts = nil
	}
	if err = requestlog.IndexAttempts(ctx, tx, id, at, stream, output, attempts); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "update request_logs set health_indexed=true where id=$1", id); err != nil {
		return err
	}
	return tx.Commit()
}
