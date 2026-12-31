package admin

import (
	"context"
	"database/sql"
	"encoding/json"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

type auditWriter struct {
	http.ResponseWriter
	state *requestState
}

func (w *auditWriter) WriteHeader(status int) {
	w.state.status = status
	w.ResponseWriter.WriteHeader(status)
}

func (w *auditWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *auditWriter) Flush() { _ = http.NewResponseController(w.ResponseWriter).Flush() }

// Audit attaches action details to the write recorded by Auth.
func Audit(r *http.Request, action, targetType, targetID string, details any) {
	state := stateFrom(r)
	if state == nil {
		return
	}
	state.action = action
	if details == nil && targetID != "" {
		details = map[string]string{targetType + "Id": targetID}
	}
	state.details = details
}

// SkipAudit suppresses the audit entry for a successful request that changed nothing.
func SkipAudit(r *http.Request) {
	if state := stateFrom(r); state != nil {
		state.skipAudit = true
	}
}

// WriteSuccessAudit writes an authenticated change's audit entry in tx.
func WriteSuccessAudit(tx *sql.Tx, w http.ResponseWriter, r *http.Request, details any) error {
	state := stateFrom(r)
	if state == nil {
		return nil
	}
	data, err := json.Marshal(details)
	if err != nil {
		return err
	}
	event := state.admin.auditEntry(r, w, state, http.StatusOK, data)
	err = event.insert(r.Context(), tx)
	if err != nil {
		state.admin.auditFailed(state.action, err)
	}
	return err
}

// AuditCommitted suppresses the fallback write once the transaction commits.
func AuditCommitted(r *http.Request) {
	if state := stateFrom(r); state != nil {
		state.auditCommitted = true
	}
}

func (s *Service) recordAudit(r *http.Request, w *auditWriter) {
	a := w.state
	if a.skipAudit && a.status < 400 {
		return
	}
	if a.status < 400 {
		if a.actor != "" {
			s.ProvidersChanged()
		}
		if a.auditCommitted {
			return
		}
	}
	var details json.RawMessage
	if a.details != nil {
		details, _ = json.Marshal(a.details)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	event := s.auditEntry(r, w, a, a.status, details)
	err := s.persistAudit(ctx, event)
	if err != nil {
		s.auditFailed(a.action, err)
	}
}

type auditExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

type auditEntry struct {
	ID, Actor, Action, Method, Path string
	RequestID, SourceIP, ErrorCode  string
	Status                          int
	CreatedAt                       int64
	Details                         json.RawMessage
}

func (s *Service) auditEntry(r *http.Request, w http.ResponseWriter, state *requestState, status int, details json.RawMessage) auditEntry {
	return auditEntry{
		Actor: httpapi.Clip(state.actor, 100), Action: httpapi.Clip(state.action, 80), Method: httpapi.Clip(r.Method, 10), Path: httpapi.Clip(r.URL.Path, 500),
		RequestID: httpapi.Clip(w.Header().Get("X-Request-Id"), 64), SourceIP: httpapi.Clip(s.sourceIP(r), 100), ErrorCode: httpapi.Clip(w.Header().Get("X-Prism-Error-Code"), 100),
		Status: status, CreatedAt: time.Now().UnixMilli(), Details: details,
	}
}

func (e auditEntry) insert(ctx context.Context, db auditExecer) error {
	result := "success"
	if e.Status >= 400 {
		result = "failure"
	}
	query := `insert into admin_audit_logs(actor,action,method,path,status_code,result,request_id,source_ip,error_code,created_at,details)
        select nullif($1,''),$2,$3,$4,$5,$6,$7,$8,nullif($9,''),$10,$11`
	args := []any{e.Actor, e.Action, e.Method, e.Path, e.Status, result, e.RequestID, e.SourceIP, e.ErrorCode, e.CreatedAt, store.Nullable(string(e.Details))}
	if e.ID != "" {
		// Both writes share the statement transaction so an ambiguous commit can be retried safely.
		query = `with receipt as (
            insert into durable_admin_audit_receipts(event_id,created_at) values($12,$10)
            on conflict(event_id) do nothing returning event_id
        ) ` + query + " from receipt"
		args = append(args, e.ID)
	}
	_, err := db.ExecContext(ctx, query, args...)
	return err
}

func (s *Service) auditFailed(action string, err error) {
	if s.metrics != nil {
		s.metrics.AuditWriteFailures.Inc()
	}
	log.Printf("audit failed for %s: %T", action, err)
}

func (s *Service) auditLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit < 1 || limit > 500 {
		limit = 100
	}

	before, beforeErr := httpapi.Number(q, "beforeId", 0)
	from, fromErr := httpapi.Number(q, "from", 0)
	to, toErr := httpapi.Number(q, "to", 0)
	if beforeErr != nil || fromErr != nil || toErr != nil || (to > 0 && from >= to) {
		httpapi.Fail(w, 400, "invalid_audit_time_range", "查询范围无效")
		return
	}
	rows, err := s.db.QueryContext(r.Context(), `select json_build_object('id',id,'actor',actor,'action',action,'method',method,'path',path,'statusCode',status_code,'result',result,'requestId',request_id,'sourceIp',source_ip,'errorCode',error_code,'createdAt',created_at,'details',details::json) from admin_audit_logs
      where ($1::bigint=0 or id<$1) and created_at>=$2 and ($3::bigint=0 or created_at<$3) and ($4='' or actor=$4) and ($5='' or action=$5) and ($6='' or result=$6) order by id desc limit $7`, before, from, to, q.Get("actor"), q.Get("action"), q.Get("result"), limit)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	records, err := store.ReadJSONRows(rows)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, http.StatusOK, records)
}
