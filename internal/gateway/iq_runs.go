package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
)

const iqRecordColumns = `,'benchmark',benchmark,'benchmarkLabel',CASE benchmark WHEN 'pelican' THEN '鹈鹕骑行' ELSE '糖果测试' END,
 'verdict',verdict,'verdictLabel',CASE WHEN manual_verdict='passed' THEN '人工通过' WHEN manual_verdict='incorrect' THEN '人工未通过'
  WHEN verdict='passed' THEN '通过' WHEN verdict='incorrect' THEN '未通过' WHEN verdict='review' THEN '需人工查看' ELSE '失败' END,
 'upstreamModel',upstream_model,'upstreamReportedModel',upstream_reported_model,
 'questionId',question_id,'questionTitle',question_title,'answerType',answer_type,
 'manualVerdict',manual_verdict,'manualScore',manual_score,'manualNote',manual_note,'manualUpdatedAt',manual_updated_at,
 'judgeResult',CASE WHEN judge_id IS NOT NULL AND judge_verdict IS NOT NULL THEN json_build_object(
   'judgeId',judge_id,'judgeLabel',coalesce(judge_label,judge_id),'verdict',judge_verdict,'label',coalesce(judge_result_label,judge_verdict),
   'reason',judge_reason,'score',judge_score,'details',coalesce(nullif(judge_details,''),'{}')::json,'checkedAt',judge_checked_at) END`

const iqDetailColumns = `,'prompt',prompt,'responseText',response_text,'expectedAnswer',expected_answer,'matchedAnswer',matched_answer,
 'expectedAnswerValue',expected_answer_value,'actualAnswer',actual_answer,'legacyCandy',benchmark='candy' AND judge_id IS NOT NULL`

func evaluateIQ(benchmark, text, kind, expected, problem string) iqEvaluation {
	result := iqEvaluation{verdict: "failed"}
	switch {
	case problem != "":
		result.check("request", "上游请求成功", false)
		result.checks[0]["detail"] = clipModelText(problem, 400)
	case strings.TrimSpace(text) == "":
		result.check("response", "上游返回文本", false)
	case benchmark == "candy":
		return evaluateCandy(text, kind, expected)
	default:
		return analyzePelican(text)
	}
	return result
}

// Rebuild local diagnostics from the immutable run snapshot. Reading a record
// must never consult the current question bank or send it to a judge again.
func addIQChecks(data fields) {
	text, _ := data["responseText"].(string)
	benchmark, _ := data["benchmark"].(string)
	kind, _ := data["answerType"].(string)
	expected, _ := data["expectedAnswerValue"].(string)
	problem, _ := data["errorMessage"].(string)
	if data["success"] != true && problem == "" {
		problem = "请求失败"
	}
	result := evaluateIQ(benchmark, text, kind, expected, problem)
	if data["legacyCandy"] == true && data["success"] == true {
		result = iqEvaluation{html: iqHTML(text)}
		result.check("answer", "旧版规则：最终答案与预设答案一致", data["matchedAnswer"] != nil)
	}
	delete(data, "legacyCandy")
	data["checks"], data["html"] = result.checks, logValue(result.html)
}

func (s *Server) runIQ(ctx context.Context, job detectionJob) (testInsert, error) {
	req, target, q := job.request, job.target, job.question
	budget := 8192
	if req.Benchmark == "pelican" {
		budget = 12000
	}
	check := s.checkModel(ctx, target, req.Prompt, budget, iqTimeout(req.Benchmark, req.Timeout), req.Benchmark == "candy")
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	result := evaluateIQ(req.Benchmark, check.text, q.AnswerType, q.ExpectedAnswer, check.failure)
	var judge iqJudge
	if req.Benchmark == "pelican" && check.failure == "" {
		judge = s.judgePelican(ctx, req.JudgeID, result)
		if result.verdict != "failed" {
			result.verdict = judge.verdict
			if result.verdict == "failed" {
				result.verdict = "review"
			}
		}
	}
	var details any
	if judge.details != nil {
		data, err := json.Marshal(judge.details)
		if err != nil {
			return nil, err
		}
		details = string(data)
	}
	var tokens [5]any
	if u := check.usage; u != (protocol.Usage{}) {
		tokens = [5]any{u.Input, u.Output, u.Cached, u.Reasoning, u.Total}
	}
	return func(ctx context.Context, tx *sql.Tx) (int64, error) {
		var id int64
		err := tx.QueryRowContext(ctx, `INSERT INTO iq_test_runs(
    benchmark,channel_id,channel_name,channel_key_id,channel_key_name,model,upstream_model,protocol,
    success,status_code,latency_ms,verdict,prompt,response_text,expected_answer,matched_answer,
    question_id,question_title,answer_type,expected_answer_value,actual_answer,error_message,
    input_tokens,output_tokens,cached_tokens,reasoning_tokens,total_tokens,upstream_reported_model,
    judge_id,judge_label,judge_verdict,judge_result_label,judge_reason,judge_score,judge_details,judge_checked_at,created_at)
   VALUES($1,$2,$3,$4,$5,$6,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,
    $22,$23,$24,$25,$26,$27,$28,$29,$30,$31,$32,$33,$34,$35,$36) RETURNING id`,
			req.Benchmark, target.channel.ID, target.channel.Name, target.key.ID, target.key.Name, target.model, target.proto,
			check.failure == "", logValue(check.status), check.latency, result.verdict, req.Prompt, logValue(check.text), result.expected, result.matched,
			logValue(q.ID), logValue(q.Title), logValue(q.AnswerType), logValue(q.ExpectedAnswer), logValue(result.actual), logValue(check.failure),
			tokens[0], tokens[1], tokens[2], tokens[3], tokens[4], logValue(check.reported),
			logValue(req.JudgeID), logValue(judge.name), logValue(judge.verdict), logValue(judge.label), logValue(judge.reason), judge.score, details, logValue(judge.checkedAt), nowMS()).Scan(&id)
		return id, err
	}, nil
}

func (s *Server) manualVerdict(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Verdict, Note string
		Score         *int
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		fail(w, 400, "invalid_iq_test", "检测记录 id 无效")
		return
	}
	if !decode(w, r, &input) {
		return
	}
	input.Verdict = strings.ToLower(strings.TrimSpace(input.Verdict))
	input.Note = strings.TrimSpace(input.Note)
	if input.Verdict != "passed" && input.Verdict != "incorrect" {
		fail(w, 400, "invalid_iq_manual_verdict", "人工判定必须是 passed 或 incorrect")
		return
	}
	if input.Score != nil && (*input.Score < 1 || *input.Score > 5) {
		fail(w, 400, "invalid_iq_manual_score", "人工评分必须在 1..5 之间")
		return
	}
	if utf8.RuneCountInString(input.Note) > 500 || strings.ContainsRune(input.Note, 0) {
		fail(w, 400, "invalid_iq_manual_note", "人工备注无效或超过 500 个字符")
		return
	}
	var benchmark, text string
	err = s.db.QueryRowContext(r.Context(), "SELECT benchmark,coalesce(response_text,'') FROM iq_test_runs WHERE id=$1", id).Scan(&benchmark, &text)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "iq_test_not_found", "检测记录不存在")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	if benchmark != "pelican" {
		fail(w, 400, "iq_manual_verdict_unsupported", "只有鹈鹕骑行支持人工判定")
		return
	}
	if iqHTML(text) == "" {
		fail(w, 400, "iq_manual_verdict_no_html", "该记录没有可人工判定的 HTML 作品")
		return
	}
	var raw []byte
	err = s.db.QueryRowContext(r.Context(), `UPDATE iq_test_runs SET verdict=$2,manual_verdict=$2,manual_score=$3,manual_note=$4,
  manual_updated_at=$5 WHERE id=$1 RETURNING json_build_object(`+testRecordColumns+iqRecordColumns+iqDetailColumns+")",
		id, input.Verdict, input.Score, logValue(input.Note), nowMS()).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "iq_test_not_found", "检测记录不存在")
		return
	}
	if err != nil {
		dbError(w, err)
		return
	}
	s.audit(r, "iq_test.manual_verdict", "iq_test", r.PathValue("id"), fields{"id": id, "verdict": input.Verdict, "score": input.Score})
	writeIQDetail(w, raw)
}

func writeIQDetail(w http.ResponseWriter, raw []byte) {
	var data fields
	if err := json.Unmarshal(raw, &data); err != nil {
		dbError(w, err)
		return
	}
	addIQChecks(data)
	writeJSON(w, 200, data)
}
