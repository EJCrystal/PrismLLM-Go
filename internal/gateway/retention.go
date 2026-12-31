package gateway

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"
)

type usageMaintenance struct {
	settings          sync.Mutex
	reschedule        chan struct{}
	cleanup           sync.Mutex
	compression       sync.Mutex
	compressionCancel context.CancelFunc
}

type retention struct {
	Days        int    `json:"retentionDays"`
	Batch       int    `json:"batchSize"`
	Enabled     bool   `json:"cleanupEnabled"`
	BodyEnabled bool   `json:"requestBodyLoggingEnabled"`
	BodyLimit   int    `json:"requestBodyLogLimitKiB"`
	Interval    int    `json:"cleanupIntervalMs"`
	Clock       string `json:"dailyCleanupTime,omitempty"`
	Zone        string `json:"dailyCleanupTimezone,omitempty"`
	Cutoff      int64  `json:"cutoff"`
}

func (s *Server) retentionPolicy(ctx context.Context) (retention, error) {
	v := retention{
		Days:    max(1, min(3650, envInt("REQUEST_LOG_RETENTION_DAYS", 30))),
		Batch:   max(100, min(100000, envInt("REQUEST_LOG_CLEANUP_BATCH_SIZE", 5000))),
		Enabled: envBool("REQUEST_LOG_CLEANUP_ENABLED", true), BodyLimit: 64,
		Interval: max(60_000, envInt("REQUEST_LOG_CLEANUP_INTERVAL_MS", 3_600_000)),
	}
	err := s.db.QueryRowContext(ctx, `select cleanup_enabled,coalesce(retention_days,$1),coalesce(daily_cleanup_time,''),
        coalesce(daily_cleanup_timezone,''),request_body_logging_enabled,request_body_log_limit_kib
        from retention_settings where id=1`, v.Days).Scan(&v.Enabled, &v.Days, &v.Clock, &v.Zone, &v.BodyEnabled, &v.BodyLimit)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	v.Cutoff = nowMS() - int64(v.Days)*dayMillis
	v.BodyLimit = max(64, min(2048, v.BodyLimit))
	return v, err
}

func (s *Server) retentionAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPut:
		s.updateRetention(w, r)
	case http.MethodPost:
		result, err := s.cleanupLogs(r.Context())
		if err != nil {
			dbError(w, err)
			return
		}
		s.audit(r, "request_log.cleanup", "", "", result)
		writeJSON(w, 200, result)
	default:
		policy, err := s.retentionPolicy(r.Context())
		if err != nil {
			dbError(w, err)
			return
		}
		writeJSON(w, 200, policy)
	}
}

func (s *Server) updateRetention(w http.ResponseWriter, r *http.Request) {
	var input struct {
		CleanupEnabled, RequestBodyLoggingEnabled *bool
		RequestBodyLogLimitKiB, RetentionDays     *int
		DailyCleanupTime, DailyCleanupTimezone    *string
	}
	if !decode(w, r, &input) {
		return
	}
	if input.CleanupEnabled == nil {
		fail(w, 400, "invalid_cleanup_enabled", "请指定是否启用自动清理")
		return
	}
	if n := input.RequestBodyLogLimitKiB; n != nil && (*n < 64 || *n > 2048) {
		fail(w, 400, "invalid_request_body_log_limit", "请求正文日志上限必须在 64..2048 KiB 之间")
		return
	}
	if n := input.RetentionDays; n != nil && (*n < 1 || *n > 3650) {
		fail(w, 400, "invalid_retention_days", "请求日志保留天数必须在 1 到 3650 之间")
		return
	}
	if input.DailyCleanupTimezone != nil && (input.DailyCleanupTime == nil || *input.DailyCleanupTime == "") {
		fail(w, 400, "invalid_daily_cleanup", "设置清理时区时请同时指定每日清理时间")
		return
	}
	// A partial update must merge against the latest committed values.
	m := &s.maintenance
	m.settings.Lock()
	defer m.settings.Unlock()
	ctx := r.Context()
	v, err := s.retentionPolicy(ctx)
	if err != nil {
		dbError(w, err)
		return
	}
	previous := v
	v.Enabled = *input.CleanupEnabled
	if input.RequestBodyLoggingEnabled != nil {
		v.BodyEnabled = *input.RequestBodyLoggingEnabled
	}
	if input.RequestBodyLogLimitKiB != nil {
		v.BodyLimit = *input.RequestBodyLogLimitKiB
	}
	if input.RetentionDays != nil {
		v.Days = *input.RetentionDays
	}
	if input.DailyCleanupTime != nil {
		v.Clock = strings.TrimSpace(*input.DailyCleanupTime)
		if v.Zone == "" {
			v.Zone = "UTC"
		}
		if input.DailyCleanupTimezone != nil {
			v.Zone = strings.TrimSpace(*input.DailyCleanupTimezone)
		}
		if *input.DailyCleanupTime == "" {
			v.Zone = ""
		} else if _, _, err := dailyWindow(time.Now(), v.Zone, v.Clock); err != nil || v.Clock == "" || v.Zone == "" {
			fail(w, 400, "invalid_daily_cleanup", "请填写有效的清理时间（HH:mm）和时区（如 Asia/Shanghai）")
			return
		}
	}
	_, err = s.db.ExecContext(ctx, `insert into retention_settings as t (id,cleanup_enabled,retention_days,daily_cleanup_time,
        daily_cleanup_timezone,request_body_logging_enabled,request_body_log_limit_kib,updated_at) values (1,$1,$2,$3,$4,$5,$6,$7)
        on conflict(id) do update set cleanup_enabled=$1, retention_days=coalesce($2,t.retention_days), daily_cleanup_time=$3,
          daily_cleanup_timezone=$4,request_body_logging_enabled=$5, request_body_log_limit_kib=$6,updated_at=$7`,
		v.Enabled, input.RetentionDays, logValue(v.Clock), logValue(v.Zone), v.BodyEnabled, v.BodyLimit, nowMS())
	if err != nil {
		dbError(w, err)
		return
	}
	if previous.Enabled != v.Enabled || previous.Clock != v.Clock || previous.Zone != v.Zone {
		select {
		case m.reschedule <- struct{}{}:
		default:
		}
	}
	v.Cutoff = nowMS() - int64(v.Days)*dayMillis
	s.audit(r, "request_log.retention.update", "", "", v)
	writeJSON(w, 200, v)
}

func (s *Server) cleanupLogs(ctx context.Context) (fields, error) {
	s.maintenance.cleanup.Lock()
	defer s.maintenance.cleanup.Unlock()
	v, err := s.retentionPolicy(ctx)
	if err != nil {
		return nil, err
	}
	var deleted int64
	for _, table := range []string{"request_logs", "redaction_hits", "redaction_request_logs"} {
		// Each page is a separate transaction. Request bodies and attempts cascade.
		for {
			res, err := s.db.ExecContext(ctx, "delete from "+table+" where id in (select id from "+table+" where created_at<$1 order by created_at,id limit $2)", v.Cutoff, v.Batch)
			if err != nil {
				return nil, err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return nil, err
			}
			if table == "request_logs" {
				deleted += n
			}
			if n < int64(v.Batch) {
				break
			}
		}
	}
	return fields{"deleted": deleted, "cutoff": v.Cutoff}, nil
}

func (s *Server) scheduleCleanup(ctx context.Context) {
	wake := make(chan struct{}, 1)
	s.maintenance.settings.Lock()
	s.maintenance.reschedule = wake
	s.maintenance.settings.Unlock()
	// Interval mode cleans on startup. A wall-clock schedule waits for its next occurrence.
	initial := true
	for ctx.Err() == nil {
		v, err := s.retentionPolicy(ctx)
		delay := time.Duration(v.Interval) * time.Millisecond
		if err == nil && v.Enabled && v.Clock != "" {
			var next time.Time
			_, next, err = dailyWindow(time.Now(), v.Zone, v.Clock)
			delay = time.Until(next)
		} else if initial {
			delay = 0
		}
		if err != nil {
			delay = time.Minute
		} else if !v.Enabled {
			delay = time.Hour
		}
		select {
		case <-ctx.Done():
			return
		case <-wake:
			initial = true
			continue
		case <-time.After(delay):
		}
		if !v.Enabled || err != nil {
			continue
		}
		initial = false
		if _, err = s.cleanupLogs(ctx); err != nil && ctx.Err() == nil {
			log.Printf("request log cleanup failed: %T", err)
		}
	}
}

func (s *Server) runUsage(ctx context.Context) {
	go s.scheduleCleanup(ctx)
	go s.indexHistoricalHealth(ctx)
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()
	for ctx.Err() == nil {
		if err := s.replayPending(ctx, ""); err != nil && ctx.Err() == nil {
			log.Printf("usage replay pending: %T", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
