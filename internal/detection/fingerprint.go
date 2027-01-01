package detection

import (
	"context"
	"database/sql"
	"encoding/json"
	"sync"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/detection/fingerprint"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

// fingerprintTokens sums each field independently. SQL NULL distinguishes an
// unreported counter from an explicit zero in the upstream samples.
func fingerprintTokens(results []Result) [5]sql.NullInt64 {
	var totals [5]sql.NullInt64
	for _, sample := range results {
		u := sample.Usage
		values := [...]int64{u.Input, u.Output, u.Cached, u.Reasoning, u.Total}
		for i, field := range [...]protocol.UsageFields{protocol.UsageInput, protocol.UsageOutput, protocol.UsageCached, protocol.UsageReasoning, protocol.UsageTotal} {
			if u.Fields&field != 0 {
				totals[i].Int64 += values[i]
				totals[i].Valid = true
			}
		}
	}
	return totals
}

func (s *Service) runFingerprint(ctx context.Context, job detectionJob) (testInsert, error) {
	detector, err := fingerprint.Load()
	if err != nil {
		return nil, err
	}
	started := time.Now()
	target := job.target
	challenges := detector.Challenges()
	results := make([]Result, len(challenges))
	outputs := make([]fingerprint.Output, len(challenges))
	var group sync.WaitGroup
	for i, challenge := range challenges {
		group.Go(func() {
			results[i] = s.checkModel(ctx, Probe{Target: target, Prompt: challenge.Prompt, TokenLimit: 8192, Timeout: 240 * time.Second, Isolated: true})
			outputs[i] = fingerprint.Output{Expected: challenge.Count, Text: httpapi.Clip(results[i].Text, 50000)}
		})
	}
	group.Wait()
	latency := time.Since(started).Milliseconds()
	analysis := detector.Analyze(outputs)
	samples := []fields{}
	var totals Result
	for i, v := range results {
		diag := analysis.Diagnostics[i]
		samples = append(samples, fields{"index": i, "expectedCount": challenges[i].Count, "prompt": challenges[i].Prompt, "text": store.Nullable(httpapi.Clip(v.Text, 20000)),
			"parsedNumbers": diag.Parsed, "minimumNumbers": diag.Minimum, "accepted": diag.Accepted, "statusCode": store.Nullable(v.Status), "latencyMs": v.Latency,
			"errorMessage": store.Nullable(v.Failure), "reportedModel": store.Nullable(v.Reported)})
		if totals.Status == 0 {
			totals.Status = v.Status
		}
		if analysis.Used == 0 && totals.Failure == "" {
			totals.Failure = v.Failure
		}
	}
	if analysis.Used == 0 && totals.Failure == "" {
		totals.Failure = "三条回答都没有达到有效数字数量"
	}
	details, err := json.Marshal(analysis)
	if err != nil {
		return nil, err
	}
	records, err := json.Marshal(samples)
	if err != nil {
		return nil, err
	}
	tokens := fingerprintTokens(results)
	return func(ctx context.Context, tx *sql.Tx) (int64, error) {
		var id int64
		err := tx.QueryRowContext(ctx, `INSERT INTO fingerprint_test_runs(channel_id,channel_name,channel_key_id,channel_key_name,model,protocol,success,status_code,latency_ms,
            decision,prediction,prediction_name,probability,used_outputs,total_outputs,analysis,samples,error_message,input_tokens,output_tokens,cached_tokens,reasoning_tokens,total_tokens,created_at)
            VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24) RETURNING id`,
			target.Channel.ID, target.Channel.Name, target.Key.ID, target.Key.Name, target.Model, target.Protocol, analysis.Used > 0, store.Nullable(totals.Status), latency,
			analysis.Decision, analysis.Prediction, analysis.PredictionName, analysis.Probability, analysis.Used, analysis.Total, string(details), string(records), store.Nullable(totals.Failure),
			tokens[0], tokens[1], tokens[2], tokens[3], tokens[4], time.Now().UnixMilli()).Scan(&id)
		return id, err
	}, nil
}
