package detection

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/detection/fingerprint"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

// Register installs model connectivity checks, IQ tests and fingerprint jobs.
func (s *Service) Register(m *http.ServeMux) {
	m.HandleFunc("GET /admin/api/model-test-settings", s.testSettings)
	m.HandleFunc("PUT /admin/api/model-test-settings", s.testSettings)
	m.HandleFunc("POST /admin/api/channels/{id}/model-test", s.testModel)
	m.HandleFunc("GET /admin/api/model-tests/targets", s.modelTargets)
	iq := func(path string, fn http.HandlerFunc) { m.HandleFunc(path, s.enabledTest(false, fn)) }
	iq("GET /admin/api/iq-tests/targets", s.modelTargets)
	iq("GET /admin/api/iq-tests/benchmarks", iqBenchmarks)
	iq("GET /admin/api/iq-tests/judges", s.iqJudges)
	iq("GET /admin/api/iq-tests/questions", s.iqQuestions)
	iq("POST /admin/api/iq-tests/questions", s.iqQuestions)
	iq("PUT /admin/api/iq-tests/questions/{id}", s.iqQuestions)
	iq("DELETE /admin/api/iq-tests/questions/{id}", s.iqQuestions)
	// A literal final segment here would make /questions/manual-verdict
	// ambiguous with the question editor in net/http.ServeMux.
	iq("PUT /admin/api/iq-tests/{id}/{action}", func(w http.ResponseWriter, r *http.Request) {
		if r.PathValue("action") != "manual-verdict" {
			http.NotFound(w, r)
			return
		}
		s.manualVerdict(w, r)
	})
	m.HandleFunc("GET /admin/api/model-tests/fingerprint/info", s.enabledTest(true, fingerprintInfo))
	for _, path := range []string{"/admin/api/iq-tests", "/admin/api/model-tests/fingerprint"} {
		m.HandleFunc("GET "+path, s.testRecords)
		m.HandleFunc("GET "+path+"/{id}", s.testRecords)
		m.HandleFunc("GET "+path+"/jobs/{jobId}", s.testJob)
		m.HandleFunc("POST "+path, s.enabledTest(strings.HasSuffix(path, "fingerprint"), s.startTestJob))
	}
}

func (s *Service) enabledTest(fp bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var iq, detector bool
		err := s.db.QueryRowContext(r.Context(), "SELECT iq_test_enabled,fingerprint_test_enabled FROM model_test_settings WHERE id=1").Scan(&iq, &detector)
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		if fp && (!detector || !config.Bool("FINGERPRINT_ENABLED", true)) {
			httpapi.Fail(w, 403, "feature_disabled", "指纹检测已关闭")
			return
		}
		if !fp && (!iq || !config.Bool("IQ_TEST_ENABLED", true)) {
			httpapi.Fail(w, 403, "feature_disabled", "智商检测已关闭")
			return
		}
		next(w, r)
	}
}

func fingerprintInfo(w http.ResponseWriter, r *http.Request) {
	detector, err := fingerprint.Load()
	if err != nil {
		httpapi.Fail(w, 503, "fingerprint_detector_unavailable", "指纹检测参考库不可用")
		return
	}
	httpapi.JSON(w, 200, fields{"modelCount": len(detector.ModelIDs), "bankBuiltAt": detector.BankBuiltAt, "detectorSha256": detector.SHA256})
}

type testRequest struct {
	ChannelID       string `json:"channelId"`
	KeyID           string `json:"keyId,omitempty"`
	Model           string `json:"model"`
	Protocol        string `json:"protocol,omitempty"`
	JobID           string `json:"jobId,omitempty"`
	Benchmark       string `json:"benchmark,omitempty"`
	JudgeID         string `json:"judgeId,omitempty"`
	UseQuestionBank bool   `json:"useQuestionBank,omitempty"`
	Prompt          string `json:"prompt,omitempty"`
	Timeout         *int   `json:"timeoutMs,omitempty"`
}

type detectionJob struct {
	id, kind string
	request  testRequest
	target   Target
	question iqQuestion
}

func testKind(r *http.Request) string {
	if strings.HasPrefix(r.URL.Path, "/admin/api/model-tests/fingerprint") {
		return "fingerprint"
	}
	return "iq"
}

func (s *Service) testJob(w http.ResponseWriter, r *http.Request) {
	s.respondJob(w, r, testKind(r), r.PathValue("jobId"), 200, nil)
}
func (s *Service) respondJob(w http.ResponseWriter, r *http.Request, kind, id string, status int, input *testRequest) {
	if kind == "fingerprint" {
		if err := s.expireFingerprintJobs(r.Context(), id); err != nil {
			httpapi.DBError(w, err)
			return
		}
	}
	var raw, output []byte
	err := s.db.QueryRowContext(r.Context(), `SELECT request_json,json_build_object('jobId',job_id,'status',status,
        'runId',run_id,'error',error) FROM `+kind+`_test_jobs WHERE job_id=$1`, id).Scan(&raw, &output)
	if errors.Is(err, sql.ErrNoRows) {
		httpapi.Fail(w, 404, kind+"_test_job_not_found", "检测任务不存在")
		return
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	if input != nil {
		var prior testRequest
		if json.Unmarshal(raw, &prior) != nil || prior.ChannelID != input.ChannelID || prior.Model != input.Model || prior.KeyID != input.KeyID || prior.Protocol != input.Protocol {
			httpapi.Fail(w, 409, "fingerprint_job_conflict", "该任务 id 已用于其他检测请求")
			return
		}
	}
	httpapi.JSON(w, status, json.RawMessage(output))
}

var fingerprintJobID = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

func (s *Service) startTestJob(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	job := detectionJob{kind: testKind(r), id: store.NewID()}
	req := &job.request
	if !httpapi.Decode(w, r, req) {
		return
	}
	req.ChannelID, req.KeyID = strings.TrimSpace(req.ChannelID), strings.TrimSpace(req.KeyID)
	req.Model, req.Protocol = strings.TrimSpace(req.Model), strings.TrimSpace(req.Protocol)
	if job.kind == "fingerprint" {
		if req.JobID != "" {
			job.id = strings.TrimSpace(req.JobID)
			if !fingerprintJobID.MatchString(job.id) {
				httpapi.Fail(w, 400, "invalid_fingerprint_job_id", "检测任务 id 格式无效")
				return
			}
			var exists bool
			if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM fingerprint_test_jobs WHERE job_id=$1)", job.id).Scan(&exists); err != nil {
				httpapi.DBError(w, err)
				return
			}
			if exists {
				s.respondJob(w, r, job.kind, job.id, 202, req)
				return
			}
		}
		if _, err := fingerprint.Load(); err != nil {
			httpapi.Fail(w, 503, "fingerprint_detector_unavailable", "指纹检测参考库不可用")
			return
		}
	}
	if req.ChannelID == "" || req.Model == "" || utf8.RuneCountInString(req.Model) > 200 {
		httpapi.Fail(w, 400, "invalid_"+job.kind+"_test", "渠道 id 或模型名无效")
		return
	}
	if req.Protocol != "" && !channel.KnownProtocol(req.Protocol) {
		httpapi.Fail(w, 400, "invalid_"+job.kind+"_test_protocol", "检测协议无效")
		return
	}
	var err error
	job.target, err = s.modelTarget(ctx, req.ChannelID, req.KeyID, req.Model, req.Protocol)
	var issue channel.Issue
	if errors.As(err, &issue) && issue.Code == "model_test_protocol_unsupported" {
		httpapi.Fail(w, 400, job.kind+"_test_protocol_unsupported", issue.Message)
		return
	}
	if channel.WriteError(w, err) {
		return
	}
	req.JobID = ""
	if job.kind == "iq" {
		if channel.WriteError(w, s.prepareIQ(ctx, &job)) {
			return
		}
		req.KeyID, req.Protocol = job.target.Key.ID, job.target.Protocol
	}
	data, err := json.Marshal(req)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	var result sql.Result
	if job.kind == "fingerprint" {
		result, err = s.db.ExecContext(ctx, `INSERT INTO fingerprint_test_jobs(job_id,status,request_json,created_at)
            VALUES($1,'running',$2,$3) ON CONFLICT(job_id) DO NOTHING`, job.id, string(data), time.Now().UnixMilli())
	} else {
		q := job.question
		result, err = s.db.ExecContext(ctx, `INSERT INTO iq_test_jobs(job_id,status,request_json,prompt,question_id,question_title,answer_type,expected_answer_value,judge_id,created_at)
            VALUES($1,'running',$2,$3,$4,$5,$6,$7,$8,$9)`, job.id, string(data), req.Prompt, store.Nullable(q.ID), store.Nullable(q.Title), store.Nullable(q.AnswerType), store.Nullable(q.ExpectedAnswer), store.Nullable(req.JudgeID), time.Now().UnixMilli())
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	if count, _ := result.RowsAffected(); count == 0 {
		s.respondJob(w, r, job.kind, job.id, 202, req)
		return
	}
	admin.Audit(r, job.kind+".run", "channel", req.ChannelID, fields{"jobId": job.id, "model": req.Model, "protocol": job.target.Protocol, "keyId": job.target.Key.ID})
	go s.executeTestJob(s.ctx, job)
	httpapi.JSON(w, 202, fields{"jobId": job.id, "status": "running", "runId": nil, "error": nil})
}

const testRecordColumns = `'id',id,'channelId',channel_id,'channelName',channel_name,'channelKeyId',channel_key_id,'channelKeyName',channel_key_name,
    'model',model,'protocol',protocol,'success',success,'statusCode',status_code,'latencyMs',latency_ms,'createdAt',created_at,'errorMessage',error_message,
    'usage',CASE WHEN coalesce(total_tokens,input_tokens,output_tokens,cached_tokens,reasoning_tokens) IS NOT NULL
    THEN json_build_object('inputTokens',input_tokens,'outputTokens',output_tokens,'cachedTokens',cached_tokens,
    'reasoningTokens',reasoning_tokens,'totalTokens',total_tokens) END`

func (s *Service) testRecords(w http.ResponseWriter, r *http.Request) {
	query := testRecordColumns
	kind := testKind(r)
	detail := r.PathValue("id") != ""
	maxLimit, defaultLimit := 200, 50
	if kind == "fingerprint" {
		maxLimit, defaultLimit = 100, 20
		query += `,'decision',decision,'prediction',prediction,'predictionName',prediction_name,'probability',probability,'usedOutputs',used_outputs,'totalOutputs',total_outputs`
		if detail {
			query += `,'analysis',analysis::json,'samples',samples::json`
		}
	} else {
		query += iqRecordColumns
		if detail {
			query += iqDetailColumns
		}
	}
	query = "SELECT json_build_object(" + query + ") FROM " + kind + "_test_runs "
	if detail {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			httpapi.Fail(w, 400, "invalid_"+kind+"_test", "检测记录 id 无效")
			return
		}
		var raw []byte
		err = s.db.QueryRowContext(r.Context(), query+"WHERE id=$1", id).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			httpapi.Fail(w, 404, kind+"_test_not_found", "检测记录不存在")
			return
		}
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		if kind == "iq" {
			writeIQDetail(w, raw)
		} else {
			httpapi.JSON(w, 200, json.RawMessage(raw))
		}
		return
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil {
		limit = defaultLimit
	}
	rows, err := s.db.QueryContext(r.Context(), query+"ORDER BY id DESC LIMIT $1", min(max(limit, 1), maxLimit))
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	items, err := store.ReadJSONRows(rows)
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	httpapi.JSON(w, 200, items)
}
