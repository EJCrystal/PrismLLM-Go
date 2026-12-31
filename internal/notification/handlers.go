package notification

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/credential"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

// Register adds the notification settings, target and delivery endpoints to the admin mux.
func (s *Service) Register(m *http.ServeMux) {
	m.HandleFunc("GET /admin/api/notification-settings", s.handleSettings)
	m.HandleFunc("PUT /admin/api/notification-settings", s.handleSettings)
	m.HandleFunc("GET /admin/api/notification-targets", s.listTargets)
	m.HandleFunc("POST /admin/api/notification-targets", s.saveTarget)
	m.HandleFunc("PUT /admin/api/notification-targets/{id}", s.saveTarget)
	m.HandleFunc("DELETE /admin/api/notification-targets/{id}", s.deleteTarget)
	m.HandleFunc("POST /admin/api/notification-targets/{id}/test", s.testTarget)
	m.HandleFunc("GET /admin/api/notification-deliveries", s.listDeliveries)
}

type settings struct {
	Enabled   bool  `json:"enabled"`
	Threshold int   `json:"consecutiveFailureThreshold"`
	Updated   int64 `json:"updatedAt"`
}

const readSettings = "select enabled,consecutive_failure_threshold,updated_at from notification_settings where id=1"
const resetStreaks = "update notification_alert_states set consecutive_failures=0 where kind='streak' and consecutive_failures>0"

func lockSettings(ctx context.Context, tx *sql.Tx) (settings, error) {
	var cfg settings
	err := tx.QueryRowContext(ctx, readSettings+" for update").Scan(&cfg.Enabled, &cfg.Threshold, &cfg.Updated)
	return cfg, err
}

func cancelDeliveries(ctx context.Context, tx *sql.Tx, id string) error {
	_, err := tx.ExecContext(ctx, `update notification_deliveries set status='cancelled',updated_at=$2,lease_token=null,lease_until=null
 where status in ('pending','in_flight') and ($1='' or target_id=$1)`, id, time.Now().UnixMilli())
	return err
}

func (s *Service) handleSettings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	cfg := settings{Threshold: 5}
	if r.Method == http.MethodGet {
		err := s.db.QueryRowContext(ctx, readSettings).Scan(&cfg.Enabled, &cfg.Threshold, &cfg.Updated)
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		httpapi.JSON(w, 200, cfg)
		return
	}
	admin.Audit(r, "notification.settings.update", "", "", nil)
	if !httpapi.Decode(w, r, &cfg) {
		return
	}
	if cfg.Threshold < 1 || cfg.Threshold > 100 {
		httpapi.Fail(w, 400, "invalid_notification_threshold", "连续失败阈值须在 1..100 之间")
		return
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer tx.Rollback()
	err = tx.QueryRowContext(ctx, `update notification_settings set enabled=$1,consecutive_failure_threshold=$2,
 updated_at=greatest(updated_at+1,$3) where id=1 returning updated_at`, cfg.Enabled, cfg.Threshold, time.Now().UnixMilli()).Scan(&cfg.Updated)
	if err == nil && !cfg.Enabled {
		err = cancelDeliveries(ctx, tx, "")
	}
	if err == nil {
		_, err = tx.ExecContext(ctx, resetStreaks)
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	s.queue.configure(cfg)
	admin.Audit(r, "notification.settings.update", "", "", cfg)
	httpapi.JSON(w, 200, cfg)
}

type targetConfig struct {
	Name       string   `json:"name"`
	Type       string   `json:"type"`
	Enabled    bool     `json:"enabled"`
	Events     []string `json:"events"`
	ChannelIDs []string `json:"channelIds"`
	Title      *string  `json:"templateTitle"`
	Body       *string  `json:"templateBody"`
}

type target struct {
	targetConfig
	ID          string          `json:"id"`
	Revision    int64           `json:"revision"`
	Updated     int64           `json:"updatedAt"`
	Credentials map[string]bool `json:"credentials"`
	Latest      json.RawMessage `json:"latestDelivery"`
	encrypted   [3]encryptedSecret
}

type encryptedSecret struct {
	ciphertext, nonce string
	version           int
}

var secretNames = [3]string{"url", "bearerToken", "signingSecret"}
var subscriptions = []string{"channel.unhealthy", "channel.recovered", "key.disabled", "key.recovered", "attempt.consecutive_failures", "attempt.recovered"}

func (t target) aad(i int) string {
	return "prism-notification:" + t.ID + ":" + secretNames[i]
}
func (t *target) reveal(vault *credential.Vault) ([3]string, bool) {
	var values [3]string
	t.Credentials = map[string]bool{}
	ok := true
	for i, c := range t.encrypted {
		var err error
		if c.ciphertext != "" {
			values[i], err = vault.Open(c.ciphertext, c.nonce, t.aad(i))
		}
		unreadable := err != nil || c.ciphertext != "" && c.version != 1
		t.Credentials[secretNames[i]+"Configured"] = !unreadable && values[i] != ""
		t.Credentials[secretNames[i]+"Unreadable"] = unreadable
		if unreadable {
			ok = false
		}
	}
	return values, ok
}

const deliveryJSON = `json_build_object('id',d.id,'eventId',d.event_id,'targetId',d.target_id,'targetName',d.target_name,
 'eventType',d.event_type,'status',d.status,'attempts',d.attempts,'nextAttemptAt',d.next_attempt_at,'createdAt',d.created_at,
 'updatedAt',d.updated_at,'lastStatusCode',d.last_status_code,'errorCode',d.error_code)`
const targetQuery = `select t.id,t.name,t.type,t.enabled,t.events,t.channel_ids,t.template_title,t.template_body,t.revision,t.updated_at,
 coalesce(c.url_ciphertext,''),coalesce(c.url_nonce,''),coalesce(c.url_key_version,1),
 coalesce(c.bearer_token_ciphertext,''),coalesce(c.bearer_token_nonce,''),coalesce(c.bearer_token_key_version,1),
 coalesce(c.signing_secret_ciphertext,''),coalesce(c.signing_secret_nonce,''),coalesce(c.signing_secret_key_version,1),
 (select ` + deliveryJSON + ` from notification_deliveries d where d.target_id=t.id order by d.created_at desc,d.queue_order desc limit 1)
 from notification_targets t left join notification_target_credentials c on t.id=c.target_id `

func scanTarget(row store.Scanner) (target, error) {
	var t target
	var events, channels []byte
	dest := []any{&t.ID, &t.Name, &t.Type, &t.Enabled, &events, &channels, &t.Title, &t.Body, &t.Revision, &t.Updated}
	for i := range t.encrypted {
		c := &t.encrypted[i]
		dest = append(dest, &c.ciphertext, &c.nonce, &c.version)
	}
	var latest []byte
	err := row.Scan(append(dest, &latest)...)
	t.Latest = latest
	if err == nil {
		err = json.Unmarshal(events, &t.Events)
	}
	if err == nil {
		err = json.Unmarshal(channels, &t.ChannelIDs)
	}
	return t, err
}

func (s *Service) listTargets(w http.ResponseWriter, r *http.Request) {
	rows, err := s.db.QueryContext(r.Context(), targetQuery+"order by t.name,t.id")
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer rows.Close()
	items := []target{}
	for rows.Next() {
		t, err := scanTarget(rows)
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		t.reveal(s.vault)
		items = append(items, t)
	}
	if err = rows.Err(); err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, 200, items)
}

func (t *targetConfig) validate(w http.ResponseWriter) bool {
	t.Name = strings.TrimSpace(t.Name)
	switch {
	case !httpapi.ValidName(t.Name) || strings.IndexFunc(t.Name, unicode.IsControl) >= 0:
		httpapi.Fail(w, 400, "invalid_notification_name", "通知目标名称需要 1..100 个字符")
	case t.Type != "webhook" && t.Type != "feishu":
		httpapi.Fail(w, 400, "invalid_notification_type", "通知类型仅支持 webhook 或 feishu")
	case len(t.Events) == 0 || len(t.Events) > len(subscriptions) || slices.ContainsFunc(t.Events, func(e string) bool { return !slices.Contains(subscriptions, e) }):
		httpapi.Fail(w, 400, "invalid_notification_events", "请至少选择一种有效通知事件")
	case len(t.ChannelIDs) > 100 || slices.ContainsFunc(t.ChannelIDs, func(id string) bool { return !httpapi.ValidName(id) }):
		httpapi.Fail(w, 400, "invalid_notification_channels", "最多选择 100 个渠道")
	default:
		t.Events = httpapi.Distinct(t.Events)
		t.ChannelIDs = httpapi.Distinct(t.ChannelIDs)
		if !validTemplate(&t.Title, 100, false) || !validTemplate(&t.Body, 4096, true) {
			httpapi.Fail(w, 400, "invalid_notification_template", "模板过长、含控制字符或未知变量")
			return false
		}
		return true
	}
	return false
}

type credentialWrite struct {
	URL, BearerToken, SigningSecret                string
	ClearURL, ClearBearerToken, ClearSigningSecret bool
}

func (t *target) editCredentials(w http.ResponseWriter, vault *credential.Vault, req credentialWrite) (changed, ok bool) {
	clear := [3]bool{req.ClearURL, req.ClearBearerToken, req.ClearSigningSecret}
	for i, value := range []string{req.URL, req.BearerToken, req.SigningSecret} {
		if strings.TrimSpace(value) == "" {
			if clear[i] {
				t.encrypted[i] = encryptedSecret{version: 1}
				changed = true
			}
			continue
		}
		if clear[i] || utf8.RuneCountInString(value) > 4096 || strings.IndexFunc(value, unicode.IsControl) >= 0 || i > 0 && strings.IndexFunc(value, func(c rune) bool { return c < 0x21 || c > 0x7e }) >= 0 {
			httpapi.Fail(w, 400, "invalid_notification_credentials", "通知凭据格式无效或同时勾选了清除")
			return false, false
		}
		if i == 0 {
			value = strings.TrimSpace(value)
			if parseTargetURL(value) == nil {
				httpapi.Fail(w, 400, "invalid_notification_url", "接收端 URL 仅支持 HTTP/HTTPS 公网地址")
				return false, false
			}
		}
		ciphertext, nonce, err := vault.Seal(value, t.aad(i))
		if err != nil {
			httpapi.DBError(w, err)
			return false, false
		}
		t.encrypted[i] = encryptedSecret{ciphertext, nonce, 1}
		changed = true
	}
	return changed, true
}

func (t target) persist(ctx context.Context, tx *sql.Tx, credentialsChanged bool) error {
	events, _ := json.Marshal(t.Events)
	channels, _ := json.Marshal(t.ChannelIDs)
	_, err := tx.ExecContext(ctx, `insert into notification_targets(id,name,type,enabled,events,channel_ids,template_title,template_body,revision,updated_at)
 values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) on conflict(id) do update set name=excluded.name,type=excluded.type,enabled=excluded.enabled,
 events=excluded.events,channel_ids=excluded.channel_ids,template_title=excluded.template_title,template_body=excluded.template_body,
 revision=excluded.revision,updated_at=excluded.updated_at`, t.ID, t.Name, t.Type, t.Enabled, string(events), string(channels), t.Title, t.Body, t.Revision, t.Updated)
	if err != nil || !credentialsChanged {
		return err
	}
	args := []any{t.ID, t.Updated}
	for _, c := range t.encrypted {
		args = append(args, c.ciphertext, c.nonce, max(1, c.version))
	}
	_, err = tx.ExecContext(ctx, `insert into notification_target_credentials(target_id,updated_at,url_ciphertext,url_nonce,url_key_version,
 bearer_token_ciphertext,bearer_token_nonce,bearer_token_key_version,signing_secret_ciphertext,signing_secret_nonce,signing_secret_key_version)
 values($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) on conflict(target_id) do update set updated_at=$2,url_ciphertext=$3,url_nonce=$4,url_key_version=$5,
 bearer_token_ciphertext=$6,bearer_token_nonce=$7,bearer_token_key_version=$8,signing_secret_ciphertext=$9,signing_secret_nonce=$10,signing_secret_key_version=$11`, args...)
	return err
}

func (s *Service) saveTarget(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	action := "notification.target.update"
	if id == "" {
		action = "notification.target.create"
	}
	admin.Audit(r, action, "target", id, nil)
	var req struct {
		targetConfig
		Revision    int64
		Credentials credentialWrite
	}
	req.Enabled = true
	req.Events = slices.Clone(subscriptions)
	if !httpapi.Decode(w, r, &req) || !req.validate(w) {
		return
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer tx.Rollback()
	if _, err = lockSettings(ctx, tx); err != nil {
		httpapi.DBError(w, err)
		return
	}
	if len(req.ChannelIDs) > 0 {
		var n int
		err = tx.QueryRowContext(ctx, "select count(*) from channels where id=any($1::varchar[])", req.ChannelIDs).Scan(&n)
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		if n != len(req.ChannelIDs) {
			httpapi.Fail(w, 400, "invalid_notification_channels", "所选渠道不存在")
			return
		}
	}
	var t target
	status := 200
	if id == "" {
		var n int
		if err = tx.QueryRowContext(ctx, "select count(*) from notification_targets").Scan(&n); err != nil {
			httpapi.DBError(w, err)
			return
		}
		if n >= 20 {
			httpapi.Fail(w, 400, "notification_target_limit", "最多配置 20 个通知目标")
			return
		}
		t.ID = store.NewID()
		status = 201
	} else {
		t, err = scanTarget(tx.QueryRowContext(ctx, targetQuery+"where t.id=$1", id))
		if errors.Is(err, sql.ErrNoRows) {
			httpapi.Fail(w, 404, "notification_target_not_found", "通知目标不存在")
			return
		}
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		if req.Revision <= 0 {
			httpapi.Fail(w, 400, "invalid_notification_revision", "通知目标版本无效，请刷新后重试")
			return
		}
		if req.Revision != t.Revision {
			httpapi.Fail(w, 409, "notification_target_changed", "通知目标已变化，请刷新后重试")
			return
		}
	}
	changed, ok := t.editCredentials(w, s.vault, req.Credentials)
	if !ok {
		return
	}
	if changed || !reflect.DeepEqual(t.targetConfig, req.targetConfig) {
		t.targetConfig = req.targetConfig
		t.Revision++
		t.Updated = time.Now().UnixMilli()
		if err = t.persist(ctx, tx, changed); err != nil {
			httpapi.DBError(w, err)
			return
		}
		if id != "" {
			if err = cancelDeliveries(ctx, tx, id); err != nil {
				httpapi.DBError(w, err)
				return
			}
			t, err = scanTarget(tx.QueryRowContext(ctx, targetQuery+"where t.id=$1", id))
			if err != nil {
				httpapi.DBError(w, err)
				return
			}
		}
	}
	if err = tx.Commit(); err != nil {
		httpapi.DBError(w, err)
		return
	}
	admin.Audit(r, action, "target", t.ID, fields{"targetId": t.ID, "type": t.Type, "enabled": t.Enabled, "credentialsChanged": changed})
	t.reveal(s.vault)
	httpapi.JSON(w, status, t)
}

func (s *Service) deleteTarget(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	admin.Audit(r, "notification.target.delete", "target", id, nil)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer tx.Rollback()
	if _, err = lockSettings(ctx, tx); err != nil {
		httpapi.DBError(w, err)
		return
	}
	result, err := tx.ExecContext(ctx, "delete from notification_targets where id=$1", id)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	if n, _ := result.RowsAffected(); n == 0 {
		httpapi.Fail(w, 404, "notification_target_not_found", "通知目标不存在")
		return
	}
	if err = cancelDeliveries(ctx, tx, id); err == nil {
		err = tx.Commit()
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	w.WriteHeader(204)
}

func (s *Service) testTarget(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	id := r.PathValue("id")
	admin.Audit(r, "notification.test", "target", id, nil)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	defer tx.Rollback()
	cfg, err := lockSettings(ctx, tx)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	t, err := scanTarget(tx.QueryRowContext(ctx, targetQuery+"where t.id=$1", id))
	if errors.Is(err, sql.ErrNoRows) {
		httpapi.Fail(w, 404, "notification_target_not_found", "通知目标不存在")
		return
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	if _, ok := t.reveal(s.vault); !ok {
		httpapi.Fail(w, 400, "notification_credentials_unreadable", "目标凭据无法解密，请在管理台重新填写")
		return
	}
	if !t.Credentials["urlConfigured"] {
		httpapi.Fail(w, 400, "notification_url_missing", "请先在管理台填写接收端 URL")
		return
	}
	if !cfg.Enabled || !t.Enabled {
		httpapi.Fail(w, 400, "notification_disabled", "请先启用通知及此目标")
		return
	}
	e := newEvent("notification.test", "info", "admin_test")
	delivery, err := enqueue(ctx, tx, e, id)
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	admin.Audit(r, "notification.test", "target", id, fields{"targetId": id, "eventId": e.ID})
	httpapi.JSON(w, 202, fields{"deliveryId": delivery, "eventId": e.ID})
}

func (s *Service) listDeliveries(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	q := r.URL.Query()
	id := strings.TrimSpace(q.Get("targetId"))
	if utf8.RuneCountInString(id) > 100 {
		httpapi.Fail(w, 400, "invalid_notification_target", "通知目标无效")
		return
	}
	page, err := httpapi.Number(q, "page", 1)
	size, errSize := httpapi.Number(q, "pageSize", 20)
	if err != nil || errSize != nil || page < 1 || page > 100000 || size < 1 || size > 100 {
		httpapi.Fail(w, 400, "invalid_pagination", "分页参数无效")
		return
	}
	var result json.RawMessage
	err = s.db.QueryRowContext(ctx, `select json_build_object('page',$2::bigint,'pageSize',$3::bigint,
 'total',(select count(*) from notification_deliveries where $1='' or target_id=$1),
 'items',array(select `+deliveryJSON+` from notification_deliveries d where $1='' or d.target_id=$1
 order by d.created_at desc,d.queue_order desc limit $3 offset $4))`, id, page, size, (page-1)*size).Scan(&result)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, 200, result)
}
