package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/gateway/fingerprint"
)

func (s *Server) registerDetection(m *http.ServeMux) {
	m.HandleFunc("GET /admin/api/model-tests/targets", s.modelTargets)
	iq := func(path string, fn http.HandlerFunc) { m.HandleFunc(path, s.enabledTest(false, fn)) }
	iq("GET /admin/api/iq-tests/targets", s.modelTargets)
	iq("GET /admin/api/iq-tests/benchmarks", iqBenchmarks)
	iq("GET /admin/api/iq-tests/judges", iqJudges)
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

func (s *Server) enabledTest(fp bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var iq, detector bool
		err := s.db.QueryRowContext(r.Context(), "SELECT iq_test_enabled,fingerprint_test_enabled FROM model_test_settings WHERE id=1").Scan(&iq, &detector)
		if err != nil {
			dbError(w, err)
			return
		}
		if fp && (!detector || !envBool("FINGERPRINT_ENABLED", true)) {
			fail(w, 403, "feature_disabled", "指纹检测已关闭")
			return
		}
		if !fp && (!iq || !envBool("IQ_TEST_ENABLED", true)) {
			fail(w, 403, "feature_disabled", "智商检测已关闭")
			return
		}
		next(w, r)
	}
}

func fingerprintInfo(w http.ResponseWriter, r *http.Request) {
	detector, err := fingerprint.Load()
	if err != nil {
		fail(w, 503, "fingerprint_detector_unavailable", "指纹检测参考库不可用")
		return
	}
	writeJSON(w, 200, fields{"modelCount": len(detector.ModelIDs), "bankBuiltAt": detector.BankBuiltAt, "detectorSha256": detector.SHA256})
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
	target   modelTarget
	question iqQuestion
}

func testKind(r *http.Request) string {
	if strings.HasPrefix(r.URL.Path, "/admin/api/model-tests/fingerprint") {
		return "fingerprint"
	}
	return "iq"
}

func (s *Server) testJob(w http.ResponseWriter, r *http.Request) {
	s.respondJob(w, r, testKind(r), r.PathValue("jobId"), 200, nil)
}
func (s *Server) respondJob(w http.ResponseWriter, r *http.Request, kind, id string, status int, input *testRequest) {
	if kind == "fingerprint" {
		if err := s.expireFingerprintJobs(r.Context(), id); err != nil {
			dbError(w, err)
			return
		}
	}
	var raw, output []byte
	err := s.db.QueryRowContext(r.Context(), `SELECT request_json,json_build_object('jobId',job_id,'status',status,
        'runId',run_id,'error',error) FROM `+kind+`_test_jobs WHERE job_id=$1`, id).Scan(&raw, &output)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, kind+"_test_job_not_found", "检测任务不存在")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	if input != nil {
		var prior testRequest
		if json.Unmarshal(raw, &prior) != nil || prior.ChannelID != input.ChannelID || prior.Model != input.Model || prior.KeyID != input.KeyID || prior.Protocol != input.Protocol {
			fail(w, 409, "fingerprint_job_conflict", "该任务 id 已用于其他检测请求")
			return
		}
	}
	writeJSON(w, status, json.RawMessage(output))
}

var fingerprintJobID = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)

func (s *Server) startTestJob(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	job := detectionJob{kind: testKind(r), id: newID()}
	req := &job.request
	if !decode(w, r, req) {
		return
	}
	req.ChannelID, req.KeyID = strings.TrimSpace(req.ChannelID), strings.TrimSpace(req.KeyID)
	req.Model, req.Protocol = strings.TrimSpace(req.Model), strings.TrimSpace(req.Protocol)
	if job.kind == "fingerprint" {
		if req.JobID != "" {
			job.id = strings.TrimSpace(req.JobID)
			if !fingerprintJobID.MatchString(job.id) {
				fail(w, 400, "invalid_fingerprint_job_id", "检测任务 id 格式无效")
				return
			}
			var exists bool
			if err := s.db.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM fingerprint_test_jobs WHERE job_id=$1)", job.id).Scan(&exists); err != nil {
				dbError(w, err)
				return
			}
			if exists {
				s.respondJob(w, r, job.kind, job.id, 202, req)
				return
			}
		}
		if _, err := fingerprint.Load(); err != nil {
			fail(w, 503, "fingerprint_detector_unavailable", "指纹检测参考库不可用")
			return
		}
	}
	if req.ChannelID == "" || req.Model == "" || utf8.RuneCountInString(req.Model) > 200 {
		fail(w, 400, "invalid_"+job.kind+"_test", "渠道 id 或模型名无效")
		return
	}
	if req.Protocol != "" && !knownProtocol(req.Protocol) {
		fail(w, 400, "invalid_"+job.kind+"_test_protocol", "检测协议无效")
		return
	}
	var err error
	job.target, err = s.modelTarget(ctx, req.ChannelID, req.KeyID, req.Model, req.Protocol)
	var issue channelIssue
	if errors.As(err, &issue) && issue.code == "model_test_protocol_unsupported" {
		fail(w, 400, job.kind+"_test_protocol_unsupported", issue.message)
		return
	}
	if channelWriteError(w, err) {
		return
	}
	req.JobID = ""
	if job.kind == "iq" {
		if channelWriteError(w, s.prepareIQ(ctx, &job)) {
			return
		}
		req.KeyID, req.Protocol = job.target.key.ID, job.target.proto
	}
	data, err := json.Marshal(req)
	if err != nil {
		dbError(w, err)
		return
	}
	var result sql.Result
	if job.kind == "fingerprint" {
		result, err = s.db.ExecContext(ctx, `INSERT INTO fingerprint_test_jobs(job_id,status,request_json,created_at)
            VALUES($1,'running',$2,$3) ON CONFLICT(job_id) DO NOTHING`, job.id, string(data), nowMS())
	} else {
		q := job.question
		result, err = s.db.ExecContext(ctx, `INSERT INTO iq_test_jobs(job_id,status,request_json,prompt,question_id,question_title,answer_type,expected_answer_value,judge_id,created_at)
            VALUES($1,'running',$2,$3,$4,$5,$6,$7,$8,$9)`, job.id, string(data), req.Prompt, logValue(q.ID), logValue(q.Title), logValue(q.AnswerType), logValue(q.ExpectedAnswer), logValue(req.JudgeID), nowMS())
	}
	if err != nil {
		dbError(w, err)
		return
	}
	if count, _ := result.RowsAffected(); count == 0 {
		s.respondJob(w, r, job.kind, job.id, 202, req)
		return
	}
	s.audit(r, job.kind+".run", "channel", req.ChannelID, fields{"jobId": job.id, "model": req.Model, "protocol": job.target.proto, "keyId": job.target.key.ID})
	go s.executeTestJob(s.ctx, job)
	writeJSON(w, 202, fields{"jobId": job.id, "status": "running", "runId": nil, "error": nil})
}

// A rolling restart can overlap another instance's sampling. Only expire jobs
// past the sampling deadline, and never automatically reissue the three calls.
func (s *Server) expireFingerprintJobs(ctx context.Context, id string) error {
	now := time.Now()
	_, err := s.db.ExecContext(ctx, `UPDATE fingerprint_test_jobs SET status='failed',error='检测任务超过 8 分钟未完成，已标记失败',completed_at=$1
        WHERE status='running' AND created_at<=$2 AND ($3='' OR job_id=$3)`, now.UnixMilli(), now.Add(-8*time.Minute).UnixMilli(), id)
	return err
}

// Persisted IQ jobs retain the exact prompt and answer snapshot.
func (s *Server) resumeDetectionJobs(ctx context.Context) {
	if err := s.expireFingerprintJobs(ctx, ""); err != nil {
		log.Printf("fingerprint recovery: %T", err)
	}
	if !envBool("IQ_TEST_ENABLED", true) {
		return
	}
	rows, err := s.db.QueryContext(ctx, `SELECT job_id,request_json,prompt,coalesce(question_id,0),coalesce(question_title,''),
        coalesce(answer_type,''),coalesce(expected_answer_value,''),coalesce(judge_id,'') FROM iq_test_jobs
        WHERE status='running' AND created_at<$1 AND (SELECT iq_test_enabled FROM model_test_settings WHERE id=1) ORDER BY created_at`, s.detectionStartedAt)
	if err != nil {
		log.Printf("IQ recovery: %T", err)
		return
	}
	defer rows.Close()
	var jobs []detectionJob
	for rows.Next() {
		job := detectionJob{kind: "iq"}
		var raw []byte
		var prompt, judge string
		q := &job.question
		if err = rows.Scan(&job.id, &raw, &prompt, &q.ID, &q.Title, &q.AnswerType, &q.ExpectedAnswer, &judge); err != nil {
			log.Printf("IQ recovery: %T", err)
			return
		}
		if err = json.Unmarshal(raw, &job.request); err != nil {
			job.request = testRequest{}
		}
		job.request.Prompt, job.request.JudgeID = prompt, judge
		jobs = append(jobs, job)
	}
	if rows.Err() != nil {
		return
	}
	for _, job := range jobs {
		if ctx.Err() != nil {
			return
		}
		req := job.request
		job.target, err = s.modelTarget(ctx, req.ChannelID, req.KeyID, req.Model, req.Protocol)
		if err != nil || req.JudgeID == "manxue" && !envBool("MANXUE_ENABLED", true) {
			s.failTestJob(ctx, job)
			continue
		}
		go s.executeTestJob(ctx, job)
	}
}

func (s *Server) failTestJob(ctx context.Context, job detectionJob) {
	_, err := s.db.ExecContext(ctx, "UPDATE "+job.kind+"_test_jobs SET status='failed',completed_at=$2,error='检测任务中断或保存失败' WHERE job_id=$1 AND status='running'", job.id, nowMS())
	if err != nil {
		log.Printf("mark test failure: %T", err)
	}
}

type testInsert func(ctx context.Context, tx *sql.Tx) (int64, error)

func (s *Server) executeTestJob(ctx context.Context, job detectionJob) {
	var insert testInsert
	var err error
	limit := 200
	if job.kind == "fingerprint" {
		insert, err = s.runFingerprint(ctx, job)
		limit = 100
	} else {
		insert, err = s.runIQ(ctx, job)
	}
	if ctx.Err() != nil {
		return
	}
	if err == nil {
		err = s.finishTestJob(ctx, job, insert, limit)
	}
	if err != nil {
		log.Printf("%s job %s failed (%T)", job.kind, job.id, err)
		s.failTestJob(ctx, job)
	}
}

func (s *Server) finishTestJob(ctx context.Context, job detectionJob, insert testInsert, limit int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	runID, err := insert(ctx, tx)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "UPDATE "+job.kind+"_test_jobs SET status='completed',completed_at=$2,run_id=$3 WHERE job_id=$1 AND status='running'", job.id, nowMS(), runID)
	if err != nil {
		return err
	}
	if count, _ := result.RowsAffected(); count != 1 {
		return errors.New("检测任务已结束")
	}
	runs := job.kind + "_test_runs"
	if _, err = tx.ExecContext(ctx, "DELETE FROM "+runs+" WHERE id IN (SELECT id FROM "+runs+" ORDER BY id DESC OFFSET $1)", limit); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM "+job.kind+"_test_jobs WHERE status!='running' AND completed_at<$1", time.Now().Add(-24*time.Hour).UnixMilli()); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) runFingerprint(ctx context.Context, job detectionJob) (testInsert, error) {
	detector, err := fingerprint.Load()
	if err != nil {
		return nil, err
	}
	started := time.Now()
	target := job.target
	challenges := detector.Challenges()
	results := make([]modelCheck, len(challenges))
	outputs := make([]fingerprint.Output, len(challenges))
	var group sync.WaitGroup
	for i, challenge := range challenges {
		group.Go(func() {
			results[i] = s.checkModel(ctx, target, challenge.Prompt, 8192, 240*time.Second, true)
			outputs[i] = fingerprint.Output{Expected: challenge.Count, Text: clipModelText(results[i].text, 50000)}
		})
	}
	group.Wait()
	latency := time.Since(started).Milliseconds()
	analysis := detector.Analyze(outputs)
	samples := []fields{}
	var totals modelCheck
	for i, v := range results {
		diag := analysis.Diagnostics[i]
		samples = append(samples, fields{"index": i, "expectedCount": challenges[i].Count, "prompt": challenges[i].Prompt, "text": logValue(clipModelText(v.text, 20000)),
			"parsedNumbers": diag.Parsed, "minimumNumbers": diag.Minimum, "accepted": diag.Accepted, "statusCode": logValue(v.status), "latencyMs": v.latency,
			"errorMessage": logValue(v.failure), "reportedModel": logValue(v.reported)})
		totals.usage.Input += v.usage.Input
		totals.usage.Output += v.usage.Output
		totals.usage.Cached += v.usage.Cached
		totals.usage.Reasoning += v.usage.Reasoning
		totals.usage.Total += v.usage.Total
		if totals.status == 0 {
			totals.status = v.status
		}
		if analysis.Used == 0 && totals.failure == "" {
			totals.failure = v.failure
		}
	}
	if analysis.Used == 0 && totals.failure == "" {
		totals.failure = "三条回答都没有达到有效数字数量"
	}
	details, err := json.Marshal(analysis)
	if err != nil {
		return nil, err
	}
	records, err := json.Marshal(samples)
	if err != nil {
		return nil, err
	}
	return func(ctx context.Context, tx *sql.Tx) (int64, error) {
		var id int64
		u := totals.usage
		err := tx.QueryRowContext(ctx, `INSERT INTO fingerprint_test_runs(channel_id,channel_name,channel_key_id,channel_key_name,model,protocol,success,status_code,latency_ms,
            decision,prediction,prediction_name,probability,used_outputs,total_outputs,analysis,samples,error_message,input_tokens,output_tokens,cached_tokens,reasoning_tokens,total_tokens,created_at)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24) RETURNING id`,
			target.channel.ID, target.channel.Name, target.key.ID, target.key.Name, target.model, target.proto, analysis.Used > 0, logValue(totals.status), latency,
			analysis.Decision, analysis.Prediction, analysis.PredictionName, analysis.Probability, analysis.Used, analysis.Total, string(details), string(records), logValue(totals.failure),
			u.Input, u.Output, u.Cached, u.Reasoning, u.Total, nowMS()).Scan(&id)
		return id, err
	}, nil
}

const testRecordColumns = `'id',id,'channelId',channel_id,'channelName',channel_name,'channelKeyId',channel_key_id,'channelKeyName',channel_key_name,
    'model',model,'protocol',protocol,'success',success,'statusCode',status_code,'latencyMs',latency_ms,'createdAt',created_at,'errorMessage',error_message,
    'usage',CASE WHEN total_tokens IS NOT NULL THEN json_build_object('inputTokens',input_tokens,'outputTokens',output_tokens,'cachedTokens',cached_tokens,
    'reasoningTokens',reasoning_tokens,'totalTokens',total_tokens) END`

func (s *Server) testRecords(w http.ResponseWriter, r *http.Request) {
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
			fail(w, 400, "invalid_"+kind+"_test", "检测记录 id 无效")
			return
		}
		var raw []byte
		err = s.db.QueryRowContext(r.Context(), query+"WHERE id=$1", id).Scan(&raw)
		if errors.Is(err, sql.ErrNoRows) {
			fail(w, 404, kind+"_test_not_found", "检测记录不存在")
			return
		}
		if err != nil {
			dbError(w, err)
			return
		}
		if kind == "iq" {
			writeIQDetail(w, raw)
		} else {
			writeJSON(w, 200, json.RawMessage(raw))
		}
		return
	}
	limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
	if err != nil {
		limit = defaultLimit
	}
	rows, err := s.db.QueryContext(r.Context(), query+"ORDER BY id DESC LIMIT $1", min(max(limit, 1), maxLimit))
	if err != nil {
		dbError(w, err)
		return
	}
	items, err := readJSONRows(rows)
	if err != nil {
		dbError(w, err)
		return
	}
	writeJSON(w, 200, items)
}
