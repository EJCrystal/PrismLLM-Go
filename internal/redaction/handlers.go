package redaction

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

// Register adds redaction settings, previews and reports to the admin mux.
func (s *Service) Register(m *http.ServeMux) {
	m.HandleFunc("GET /admin/api/redaction/settings", s.settings)
	m.HandleFunc("PUT /admin/api/redaction/settings", s.settings)
	m.HandleFunc("POST /admin/api/redaction/preview", s.preview)
	m.HandleFunc("GET /admin/api/redaction/stats", s.stats)
	m.HandleFunc("GET /admin/api/redaction/requests", s.requests)
	m.HandleFunc("GET /admin/api/redaction/values", s.values)
	m.HandleFunc("GET /admin/api/request-logs/{id}/redaction-comparison", s.comparison)
	m.HandleFunc("GET /admin/api/redaction/requests/{id}/comparison", s.comparison)
	m.HandleFunc("GET /admin/api/redaction/requests/{id}/hit-comparison", s.comparison)
}

func (s *Service) settings(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	if r.Method == http.MethodPut {
		cfg := defaultConfig()
		if !httpapi.Decode(w, r, &cfg) {
			return
		}
		if err := cfg.normalize(); err != nil {
			httpapi.Fail(w, 400, "invalid_redaction_settings", err.Error())
			return
		}
		cfg.Updated = 0
		raw, _ := json.Marshal(cfg)
		_, err := s.db.ExecContext(ctx, `insert into redaction_settings(id,settings,updated_at) values(1,$1,$2)
    on conflict(id) do update set settings=excluded.settings,updated_at=greatest(excluded.updated_at,redaction_settings.updated_at+1)`, string(raw), time.Now().UnixMilli())
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		s.comparisons.clearSessions()
		admin.Audit(r, "redaction_settings.update", "", "", nil)
	}
	cfg, err := s.loadConfig(ctx)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	retention, err := s.logs.RetentionPolicy(ctx)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	var kinds, cats []fields
	for _, k := range kindNames {
		kinds = append(kinds, fields{"id": k.ID, "label": k.Label, "group": k.Group})
		if slices.Contains([]string{"SSN", "PASSPORT", "IBAN", "BIRTHDAY", "MAC", "IP"}, k.ID) {
			cats = append(cats, fields{"id": strings.ToLower(k.ID), "label": k.Label, "defaultOn": k.ID != "IP"})
		}
	}
	httpapi.JSON(w, 200, struct {
		config
		Kinds      []fields `json:"kinds"`
		Categories []fields `json:"categoryOptions"`
		Logging    bool     `json:"requestBodyLoggingEnabled"`
	}{cfg, kinds, cats, retention.BodyEnabled})
}

func (s *Service) preview(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var req struct {
		Text, Mode string
		Settings   json.RawMessage
	}
	if !httpapi.Decode(w, r, &req) {
		return
	}
	if utf8.RuneCountInString(req.Text) > 200000 {
		httpapi.Fail(w, 400, "redaction_preview_too_large", "预览文本不能超过 200000 字符")
		return
	}
	cfg := defaultConfig()
	var err error
	if len(req.Settings) == 0 || string(req.Settings) == "null" {
		cfg, err = s.loadConfig(r.Context())
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
	} else {
		if err = json.Unmarshal(req.Settings, &cfg); err == nil {
			err = cfg.normalize()
		}
		if err != nil {
			httpapi.Fail(w, 400, "invalid_redaction_settings", "脱敏设置无效")
			return
		}
	}
	d := s.newSession(cfg)
	d.preview = true
	var masked, restored string
	switch strings.ToLower(strings.TrimSpace(req.Mode)) {
	case "", "text":
		masked = d.maskText(req.Text, "")
		restored = d.restoreText(masked, false)
	case "json":
		obj, err := httpapi.DecodeObject([]byte(req.Text))
		if err != nil {
			httpapi.Fail(w, 400, "invalid_redaction_preview_json", "JSON 预览需要有效的 JSON 对象请求体")
			return
		}
		d.walk(obj, walkPath{}, false)
		data, _ := json.MarshalIndent(obj, "", "  ")
		masked = string(data)
		d.walk(obj, walkPath{}, true)
		data, _ = json.MarshalIndent(obj, "", "  ")
		restored = string(data)
	default:
		httpapi.Fail(w, 400, "invalid_redaction_preview_mode", "预览模式必须为 text 或 json")
		return
	}
	unknown := []string{}
	for k := range d.unrecovered {
		unknown = append(unknown, k)
	}
	httpapi.JSON(w, 200, fields{"maskedText": masked, "restoredText": restored, "hits": d.hits, "blocked": d.Blocked, "unrecoveredPlaceholders": unknown})
}
