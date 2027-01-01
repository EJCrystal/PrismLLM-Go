package detection

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
)

// A rolling restart can overlap another instance's sampling. Only expire jobs
// past the sampling deadline, and never automatically reissue the three calls.
func (s *Service) expireFingerprintJobs(ctx context.Context, id string) error {
	now := time.Now()
	_, err := s.db.ExecContext(ctx, `UPDATE fingerprint_test_jobs SET status='failed',error='检测任务超过 8 分钟未完成，已标记失败',completed_at=$1
        WHERE status='running' AND created_at<=$2 AND ($3='' OR job_id=$3)`, now.UnixMilli(), now.Add(-8*time.Minute).UnixMilli(), id)
	return err
}

// Resume recovers persisted IQ jobs using the original prompt and answer snapshot.
func (s *Service) Resume(ctx context.Context) {
	if err := s.expireFingerprintJobs(ctx, ""); err != nil {
		log.Printf("fingerprint recovery: %T", err)
	}
	if !config.Bool("IQ_TEST_ENABLED", true) {
		return
	}
	rows, err := s.db.QueryContext(ctx, `SELECT job_id,request_json,prompt,coalesce(question_id,0),coalesce(question_title,''),
        coalesce(answer_type,''),coalesce(expected_answer_value,''),coalesce(judge_id,'') FROM iq_test_jobs
        WHERE status='running' AND created_at<$1 AND (SELECT iq_test_enabled FROM model_test_settings WHERE id=1) ORDER BY created_at`, s.startedAt)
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
		if err != nil || req.JudgeID != "" && !s.hasJudge(req.JudgeID) {
			s.failTestJob(ctx, job)
			continue
		}
		go s.executeTestJob(ctx, job)
	}
}

func (s *Service) failTestJob(ctx context.Context, job detectionJob) {
	_, err := s.db.ExecContext(ctx, "UPDATE "+job.kind+"_test_jobs SET status='failed',completed_at=$2,error='检测任务中断或保存失败' WHERE job_id=$1 AND status='running'", job.id, time.Now().UnixMilli())
	if err != nil {
		log.Printf("mark test failure: %T", err)
	}
}

type testInsert func(ctx context.Context, tx *sql.Tx) (int64, error)

func (s *Service) executeTestJob(ctx context.Context, job detectionJob) {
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

func (s *Service) finishTestJob(ctx context.Context, job detectionJob, insert testInsert, limit int) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	runID, err := insert(ctx, tx)
	if err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "UPDATE "+job.kind+"_test_jobs SET status='completed',completed_at=$2,run_id=$3 WHERE job_id=$1 AND status='running'", job.id, time.Now().UnixMilli(), runID)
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
	// Fingerprint IDs remain idempotency keys even after their runs leave the history.
	if job.kind == "iq" {
		if _, err = tx.ExecContext(ctx, "DELETE FROM iq_test_jobs WHERE status!='running' AND completed_at<$1", time.Now().Add(-24*time.Hour).UnixMilli()); err != nil {
			return err
		}
	}
	return tx.Commit()
}
