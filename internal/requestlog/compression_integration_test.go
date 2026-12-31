package requestlog

import (
	"testing"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/testdb"
)

func TestMarkCompressionInterruptedPreservesProgress(t *testing.T) {
	db := testdb.Open(t)
	ctx := t.Context()
	svc := New(ctx, db)
	_, err := db.ExecContext(ctx,
		"UPDATE request_body_compression_state SET status='running',mode='compress',cursor_log_id=12,"+
			" scanned_rows=8,processed_rows=7,failed_rows=1,bytes_before=200,bytes_after=80,"+
			" last_verified_at=10,last_verified_rows=8,started_at=11,updated_at=12 WHERE id=1")
	if err != nil {
		t.Fatal(err)
	}
	before := time.Now().UnixMilli()
	if err := svc.MarkCompressionInterrupted(ctx); err != nil {
		t.Fatal(err)
	}
	status, err := svc.compressionStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if status.State != "paused" || status.Error == nil || *status.Error != "服务重启，任务已暂停，可手动继续" || status.Updated < before {
		t.Fatalf("unexpected interrupted status: %+v", status)
	}
	if status.Mode == nil || *status.Mode != "compress" || status.Cursor != 12 || status.Scanned != 8 || status.Processed != 7 ||
		status.Failed != 1 || status.Before != 200 || status.After != 80 || status.VerifiedAt == nil || *status.VerifiedAt != 10 ||
		status.VerifiedRows == nil || *status.VerifiedRows != 8 || status.Completed != nil {
		t.Fatalf("progress changed during recovery: %+v", status)
	}
	if _, err := db.ExecContext(ctx, "UPDATE request_body_compression_state SET updated_at=13 WHERE id=1"); err != nil {
		t.Fatal(err)
	}
	if err := svc.MarkCompressionInterrupted(ctx); err != nil {
		t.Fatal(err)
	}
	var updated, started int64
	if err := db.QueryRowContext(ctx, "SELECT updated_at,started_at FROM request_body_compression_state WHERE id=1").Scan(&updated, &started); err != nil {
		t.Fatal(err)
	}
	if updated != 13 || started != 11 {
		t.Fatalf("second recovery changed timestamps: updated_at=%d started_at=%d", updated, started)
	}
}
