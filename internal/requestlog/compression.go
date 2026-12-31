package requestlog

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

type compressionStatus struct {
	State        string  `json:"state"`
	Mode         *string `json:"mode"`
	Cursor       int64   `json:"cursorLogId"`
	Scanned      int64   `json:"scannedRows"`
	Processed    int64   `json:"processedRows"`
	Failed       int64   `json:"failedRows"`
	Before       int64   `json:"bytesBefore"`
	After        int64   `json:"bytesAfter"`
	VerifiedAt   *int64  `json:"lastVerifiedAt"`
	VerifiedRows *int64  `json:"lastVerifiedRows"`
	Remaining    int64   `json:"remainingRows"`
	Error        *string `json:"error"`
	Updated      int64   `json:"updatedAt"`
	Completed    *int64  `json:"completedAt"`
}

// MarkCompressionInterrupted records an unfinished job before serving requests.
func (s *Service) MarkCompressionInterrupted(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `update request_body_compression_state
		set status='paused',error='服务重启，任务已暂停，可手动继续',updated_at=$1
		where id=1 and status='running'`, time.Now().UnixMilli())
	return err
}

func (s *Service) compressionStatus(ctx context.Context) (compressionStatus, error) {
	var v compressionStatus
	err := s.db.QueryRowContext(ctx, `select status,mode,cursor_log_id,scanned_rows,processed_rows,failed_rows,
        bytes_before,bytes_after,last_verified_at,last_verified_rows,error,updated_at,completed_at,
        (select count(*) from request_log_bodies where body_base64 is not null and body_gzip is null)
        from request_body_compression_state where id=1`).Scan(&v.State, &v.Mode, &v.Cursor, &v.Scanned, &v.Processed,
		&v.Failed, &v.Before, &v.After, &v.VerifiedAt, &v.VerifiedRows, &v.Error, &v.Updated, &v.Completed, &v.Remaining)
	return v, err
}

func (s *Service) compressionAPI(w http.ResponseWriter, r *http.Request) {
	s.compressionMu.Lock()
	defer s.compressionMu.Unlock()
	ctx := r.Context()
	v, err := s.compressionStatus(ctx)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	if v.State == "running" && s.compressionCancel == nil {
		v.State = "paused"
		msg := "任务未在运行，可手动继续"
		v.Error = &msg
	}
	action := r.PathValue("action")
	if action == "" || action == "stop" {
		if action == "stop" && s.compressionCancel != nil {
			s.compressionCancel()
		}
		httpapi.JSON(w, 200, v)
		return
	}
	batch, batchErr := httpapi.Number(r.URL.Query(), "batchSize", 10)
	pause, pauseErr := httpapi.Number(r.URL.Query(), "pauseMs", 50)
	if batchErr != nil || batch < 1 || batch > 100 || pauseErr != nil {
		httpapi.Fail(w, 400, "invalid_compression_options", "批次大小须为 1 到 100 的整数，间隔须为整数")
		return
	}
	if s.compressionCancel != nil {
		httpapi.Fail(w, 409, "request_body_compression_running", "正文压缩任务正在运行")
		return
	}
	switch action {
	case "resume":
		if (v.State != "paused" && v.State != "failed") || v.Mode == nil {
			httpapi.Fail(w, 400, "request_body_compression_not_resumable", "没有可继续的正文压缩任务")
			return
		}
		_, err = s.db.ExecContext(ctx, `update request_body_compression_state set status='running',error=null,updated_at=$1,completed_at=null where id=1`, time.Now().UnixMilli())
	case "verify", "start":
		mode := "verify"
		if action == "start" {
			if v.VerifiedAt == nil || v.VerifiedRows == nil || v.Remaining > *v.VerifiedRows {
				httpapi.Fail(w, 400, "request_body_compression_not_verified", "请先完成历史正文验证，再执行压缩")
				return
			}
			mode = "compress"
		}
		_, err = s.db.ExecContext(ctx, `update request_body_compression_state set mode=$1,status='running',cursor_log_id=0,
            scanned_rows=0,processed_rows=0,failed_rows=0,bytes_before=0,bytes_after=0,error=null,
            started_at=$2,updated_at=$2,completed_at=null,
            last_verified_at=case when $1='compress' then last_verified_at end,
            last_verified_rows=case when $1='compress' then last_verified_rows end where id=1`, mode, time.Now().UnixMilli())
	default:
		http.NotFound(w, r)
		return
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	v, err = s.compressionStatus(ctx)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	job, cancel := context.WithCancel(s.lifetime)
	s.compressionCancel = cancel
	go s.runCompression(job, v, int(batch), time.Duration(max(0, min(5000, pause)))*time.Millisecond)
	admin.Audit(r, "request_log.compression."+action, "", "", nil)
	httpapi.JSON(w, http.StatusAccepted, v)
}

func (s *Service) runCompression(ctx context.Context, v compressionStatus, batch int, pause time.Duration) {
	var err error
	for ctx.Err() == nil {
		var ids []int64
		ids, err = s.legacyBodyIDs(ctx, v.Cursor, batch)
		if err != nil || len(ids) == 0 {
			break
		}
		for _, id := range ids {
			err = s.compressRow(ctx, id, *v.Mode)
			if err != nil {
				break
			}
			v.Cursor = id
			if pause > 0 {
				select {
				case <-ctx.Done():
				case <-time.After(pause):
				}
			}
		}
		if err != nil {
			break
		}
	}
	s.compressionMu.Lock()
	defer s.compressionMu.Unlock()
	defer s.compressionCancel()
	s.compressionCancel = nil
	finish, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	status, message := "completed", ""
	if ctx.Err() != nil {
		status, message = "paused", "任务已暂停，可手动继续"
	} else if err != nil {
		status, message = "failed", "历史正文校验或压缩失败，请检查源记录后继续"
		if errors.Is(err, errLegacyBody) {
			message = err.Error()
		}
	}
	_, err = s.db.ExecContext(finish, `update request_body_compression_state set status=$1,error=$2,updated_at=$3,
        completed_at=case when $1='completed' then $3::bigint end,
        failed_rows=failed_rows + case when $1='failed' then 1 else 0 end,
        last_verified_at=case when $1='completed' and mode='verify' then $3 else last_verified_at end,
        last_verified_rows=case when $1='completed' and mode='verify' then scanned_rows else last_verified_rows end
        where id=1`, status, store.Nullable(message), time.Now().UnixMilli())
	if err != nil {
		log.Printf("saving compression state failed: %T", err)
	}
}

func (s *Service) legacyBodyIDs(ctx context.Context, after int64, batch int) ([]int64, error) {
	rows, err := s.db.QueryContext(ctx, `select log_id from request_log_bodies where body_base64 is not null and body_gzip is null
        and log_id>$1 order by log_id limit $2`, after, batch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

var errLegacyBody = errors.New("历史正文损坏")

// Keep each replacement and its checkpoint atomic. Concurrent retention may
// already have removed a selected row; it need not be processed again.
func (s *Service) compressRow(ctx context.Context, id int64, mode string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var encoded string
	err = tx.QueryRowContext(ctx, `select body_base64 from request_log_bodies where log_id=$1 and body_base64 is not null
        and body_gzip is null for update`, id).Scan(&encoded)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return fmt.Errorf("请求日志 %d 的 Base64 解码失败，%w", id, errLegacyBody)
	}
	gz, err := compressBody(raw)
	if err != nil {
		return err
	}
	restored, err := decompressBody(gz)
	if err != nil || !bytes.Equal(raw, restored) {
		return fmt.Errorf("请求日志 %d 的 gzip 校验失败，%w", id, errLegacyBody)
	}
	if mode == "compress" {
		if _, err = tx.ExecContext(ctx, `update request_log_bodies set body_base64=null,body_gzip=$2 where log_id=$1`, id, gz); err != nil {
			return err
		}
	}
	_, err = tx.ExecContext(ctx, `update request_body_compression_state set cursor_log_id=$1,scanned_rows=scanned_rows+1,
        processed_rows=processed_rows+1,bytes_before=bytes_before+$2,bytes_after=bytes_after+$3,updated_at=$4 where id=1`,
		id, len(raw), len(gz), time.Now().UnixMilli())
	if err != nil {
		return err
	}
	return tx.Commit()
}
