package requestlog

import (
	"context"
	"database/sql"
	"errors"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

// Retention combines database settings and process defaults for log capture and cleanup.
type Retention struct {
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

// RetentionPolicy reads the current policy and computes its cutoff at the time of the query.
func (s *Service) RetentionPolicy(ctx context.Context) (Retention, error) {
	v := Retention{
		Days:    max(1, min(3650, config.Int("REQUEST_LOG_RETENTION_DAYS", 30))),
		Batch:   max(100, min(100000, config.Int("REQUEST_LOG_CLEANUP_BATCH_SIZE", 5000))),
		Enabled: config.Bool("REQUEST_LOG_CLEANUP_ENABLED", true), BodyLimit: 64,
		Interval: max(60_000, config.Int("REQUEST_LOG_CLEANUP_INTERVAL_MS", 3_600_000)),
	}
	err := s.db.QueryRowContext(ctx, `select cleanup_enabled,coalesce(retention_days,$1),coalesce(daily_cleanup_time,''),
        coalesce(daily_cleanup_timezone,''),request_body_logging_enabled,request_body_log_limit_kib
        from retention_settings where id=1`, v.Days).Scan(&v.Enabled, &v.Days, &v.Clock, &v.Zone, &v.BodyEnabled, &v.BodyLimit)
	if errors.Is(err, sql.ErrNoRows) {
		err = nil
	}
	v.Cutoff = time.Now().UnixMilli() - int64(v.Days)*dayMillis
	v.BodyLimit = max(64, min(2048, v.BodyLimit))
	return v, err
}

func (s *Service) retentionAPI(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodPut:
		s.updateRetention(w, r)
	case http.MethodPost:
		result, err := s.cleanupLogs(r.Context())
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		admin.Audit(r, "request_log.cleanup", "", "", result)
		httpapi.JSON(w, 200, result)
	default:
		policy, err := s.RetentionPolicy(r.Context())
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		httpapi.JSON(w, 200, policy)
	}
}

func (s *Service) updateRetention(w http.ResponseWriter, r *http.Request) {
	var input struct {
		CleanupEnabled, RequestBodyLoggingEnabled *bool
		RequestBodyLogLimitKiB, RetentionDays     *int
		DailyCleanupTime, DailyCleanupTimezone    *string
	}
	if !httpapi.Decode(w, r, &input) {
		return
	}
	if input.CleanupEnabled == nil {
		httpapi.Fail(w, 400, "invalid_cleanup_enabled", "请指定是否启用自动清理")
		return
	}
	if n := input.RequestBodyLogLimitKiB; n != nil && (*n < 64 || *n > 2048) {
		httpapi.Fail(w, 400, "invalid_request_body_log_limit", "请求正文日志上限必须在 64..2048 KiB 之间")
		return
	}
	if n := input.RetentionDays; n != nil && (*n < 1 || *n > 3650) {
		httpapi.Fail(w, 400, "invalid_retention_days", "请求日志保留天数必须在 1 到 3650 之间")
		return
	}
	if input.DailyCleanupTimezone != nil && (input.DailyCleanupTime == nil || *input.DailyCleanupTime == "") {
		httpapi.Fail(w, 400, "invalid_daily_cleanup", "设置清理时区时请同时指定每日清理时间")
		return
	}
	// A partial update must merge against the latest committed values.
	s.settingsMu.Lock()
	defer s.settingsMu.Unlock()
	ctx := r.Context()
	v, err := s.RetentionPolicy(ctx)
	if err != nil {
		httpapi.DBError(w, err)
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
		} else if _, _, err := config.DailyWindow(time.Now(), v.Zone, v.Clock); err != nil || v.Clock == "" || v.Zone == "" {
			httpapi.Fail(w, 400, "invalid_daily_cleanup", "请填写有效的清理时间（HH:mm）和时区（如 Asia/Shanghai）")
			return
		}
	}
	_, err = s.db.ExecContext(ctx, `insert into retention_settings as t (id,cleanup_enabled,retention_days,daily_cleanup_time,
        daily_cleanup_timezone,request_body_logging_enabled,request_body_log_limit_kib,updated_at) values (1,$1,$2,$3,$4,$5,$6,$7)
        on conflict(id) do update set cleanup_enabled=$1, retention_days=coalesce($2,t.retention_days), daily_cleanup_time=$3,
          daily_cleanup_timezone=$4,request_body_logging_enabled=$5, request_body_log_limit_kib=$6,updated_at=$7`,
		v.Enabled, input.RetentionDays, store.Nullable(v.Clock), store.Nullable(v.Zone), v.BodyEnabled, v.BodyLimit, time.Now().UnixMilli())
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	if previous.Enabled != v.Enabled || previous.Clock != v.Clock || previous.Zone != v.Zone {
		select {
		case s.reschedule <- struct{}{}:
		default:
		}
	}
	v.Cutoff = time.Now().UnixMilli() - int64(v.Days)*dayMillis
	admin.Audit(r, "request_log.retention.update", "", "", v)
	httpapi.JSON(w, 200, v)
}

func (s *Service) cleanupLogs(ctx context.Context) (map[string]int64, error) {
	s.cleanupMu.Lock()
	defer s.cleanupMu.Unlock()
	v, err := s.RetentionPolicy(ctx)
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
	return map[string]int64{"deleted": deleted, "cutoff": v.Cutoff}, nil
}

// ScheduleCleanup runs the automatic retention job until ctx is cancelled.
func (s *Service) ScheduleCleanup(ctx context.Context) {
	wake := make(chan struct{}, 1)
	s.settingsMu.Lock()
	s.reschedule = wake
	s.settingsMu.Unlock()
	// Interval mode cleans on startup. A wall-clock schedule waits for its next occurrence.
	initial := true
	for ctx.Err() == nil {
		v, err := s.RetentionPolicy(ctx)
		delay := time.Duration(v.Interval) * time.Millisecond
		if err == nil && v.Enabled && v.Clock != "" {
			var next time.Time
			_, next, err = config.DailyWindow(time.Now(), v.Zone, v.Clock)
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
