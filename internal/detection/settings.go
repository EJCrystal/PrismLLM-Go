package detection

import (
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

func (s *Service) testSettings(w http.ResponseWriter, r *http.Request) {
	iqAvailable := config.Bool("IQ_TEST_ENABLED", true)
	fpAvailable := config.Bool("FINGERPRINT_ENABLED", true)
	if r.Method == http.MethodPut {
		var req struct {
			DefaultPrompt                         string
			IQTestEnabled, FingerprintTestEnabled *bool
		}
		if !httpapi.Decode(w, r, &req) {
			return
		}
		req.DefaultPrompt = strings.TrimSpace(req.DefaultPrompt)
		if req.DefaultPrompt == "" || utf8.RuneCountInString(req.DefaultPrompt) > 4000 {
			httpapi.Fail(w, 400, "invalid_model_test_settings", "默认提示词长度必须在 1..4000 之间")
			return
		}
		if !iqAvailable {
			req.IQTestEnabled = nil
		}
		if !fpAvailable {
			req.FingerprintTestEnabled = nil
		}
		_, err := s.db.ExecContext(r.Context(), `update model_test_settings set default_prompt=$1,default_reasoning_effort=NULL,
   iq_test_enabled=coalesce($2, iq_test_enabled),fingerprint_test_enabled=coalesce($3, fingerprint_test_enabled),updated_at=$4 where id=1`,
			req.DefaultPrompt, req.IQTestEnabled, req.FingerprintTestEnabled, time.Now().UnixMilli())
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		admin.Audit(r, "model_test_settings.update", "", "", nil)
	}
	var prompt string
	var iq, fp bool
	var updated int64
	err := s.db.QueryRowContext(r.Context(), `select default_prompt,iq_test_enabled,fingerprint_test_enabled,updated_at from model_test_settings where id=1`).Scan(&prompt, &iq, &fp, &updated)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, 200, fields{"defaultPrompt": prompt, "defaultReasoningEffort": nil, "iqTestEnabled": iq && iqAvailable, "fingerprintTestEnabled": fp && fpAvailable,
		"iqTestAvailable": iqAvailable, "fingerprintTestAvailable": fpAvailable, "updatedAt": updated})
}
