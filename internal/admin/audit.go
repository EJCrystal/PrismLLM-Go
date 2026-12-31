package admin

import (
	"context"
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

func (s *Service) recordAudit(r *http.Request, w *auditWriter) {
	a := w.state
	result := "success"
	if a.status >= 400 {
		result = "failure"
	} else if a.actor != "" {
		s.ProvidersChanged()
	}
	var details *string
	if a.details != nil {
		data, err := json.Marshal(a.details)
		if err == nil {
			v := string(data)
			details = &v
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_, err := s.db.ExecContext(ctx, `insert into admin_audit_logs(actor,action,method,path,status_code,result,request_id,source_ip,error_code,created_at,details)
        values(nullif($1,''),$2,$3,left($4,500),$5,$6,$7,$8,nullif($9,''),$10,$11)`, a.actor, a.action, r.Method, r.URL.Path, a.status, result, w.Header().Get("X-Request-Id"), s.sourceIP(r), w.Header().Get("X-Prism-Error-Code"), time.Now().UnixMilli(), details)
	if err != nil {
		log.Printf("audit failed for %s: %T", a.action, err)
	}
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
