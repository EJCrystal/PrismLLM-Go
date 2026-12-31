package fingerprint

import (
	"cmp"
	"fmt"
	"math"
	"slices"
)

type Output struct {
	Expected int    `json:"expected_count"`
	Text     string `json:"text"`
}
type Diagnostic struct {
	Index    int  `json:"index"`
	Parsed   int  `json:"parsedNumbers"`
	Minimum  int  `json:"minimumNumbers"`
	Accepted bool `json:"accepted"`
	Outside  int  `json:"rawOutOfRangeCount"`
}
type Sequence struct {
	Autocorrelation float64 `json:"autocorrelation"`
	SmallStepShare  float64 `json:"smallStepShare"`
	ModelLike       bool    `json:"modelLike"`
}
type Candidate struct {
	Model       string   `json:"model"`
	DisplayName string   `json:"displayName"`
	Family      string   `json:"family"`
	FamilyName  string   `json:"familyName"`
	Score       float64  `json:"score"`
	Probability *float64 `json:"probability"`
}
type Analysis struct {
	Decision             string       `json:"decision"`
	Method               string       `json:"method"`
	Prediction           *string      `json:"prediction"`
	PredictionName       string       `json:"predictionName"`
	FamilyPrediction     *string      `json:"familyPrediction"`
	FamilyPredictionName string       `json:"familyPredictionName"`
	Probability          *float64     `json:"probability"`
	ProbabilityStatus    string       `json:"probabilityStatus"`
	Used                 int          `json:"usedOutputs"`
	Total                int          `json:"totalOutputs"`
	RankingScore         *float64     `json:"rankingScore"`
	Results              []Candidate  `json:"results"`
	Diagnostics          []Diagnostic `json:"diagnostics"`
	Sequence             *Sequence    `json:"sequence"`
	EvidenceLabel        string       `json:"evidenceLabel"`
	EvidenceReason       string       `json:"evidenceReason"`
	SHA256               string       `json:"detectorSha256"`
	BankBuiltAt          string       `json:"bankBuiltAt"`
}

func (d *Detector) Analyze(outputs []Output) Analysis {
	result := Analysis{Total: len(outputs), SHA256: d.SHA256, BankBuiltAt: d.BankBuiltAt, Results: []Candidate{}, ProbabilityStatus: "unavailable"}
	var samples [][]int
	var correlations, smallSteps vector
	for i, out := range outputs {
		values, outside := parseNumbers(out.Text)
		minimum := max(80, int(math.Ceil(float64(out.Expected)*0.55)))
		accepted := len(values) >= minimum
		result.Diagnostics = append(result.Diagnostics, Diagnostic{i, len(values), minimum, accepted, outside})
		if !accepted {
			continue
		}
		samples = append(samples, values)
		correlation, small := shape(values)
		correlations = append(correlations, correlation)
		smallSteps = append(smallSteps, small)
	}
	result.Used = len(samples)
	if result.Used == 0 {
		result.Decision, result.Method = "unscorable", "complete-three-answers"
		result.PredictionName = "需要三条完整回答"
		result.EvidenceLabel = result.PredictionName
		result.EvidenceReason = "没有达到数字数量要求的回答。"
		return result
	}
	sequence := &Sequence{Autocorrelation: correlations.median(), SmallStepShare: smallSteps.median()}
	result.Sequence = sequence
	sequence.ModelLike = sequence.Autocorrelation <= -0.23 || sequence.SmallStepShare <= 0.05
	if !sequence.ModelLike {
		result.Decision, result.Method = "not_model", "sequence-shape"
		result.PredictionName = "不像语言模型回答"
		result.EvidenceLabel = result.PredictionName
		result.EvidenceReason = "相邻数字的变化方式与参考库中的语言模型回答不同，常见于程序生成、排序或打乱顺序的数字。"
		return result
	}
	scores := d.rank(samples)
	var probabilities vector
	if result.Used < 3 {
		result.Decision, result.Method = "partial", "shared-ranker-partial-v1"
		result.EvidenceLabel = "部分样本排名"
		result.EvidenceReason = fmt.Sprintf("使用 %d/3 条有效回答生成排名。补齐三条有效回答后才能计算置信度。", result.Used)
	} else {
		result.Decision = "scored"
		probabilities = d.calibrate(scores)
		if probabilities != nil {
			result.ProbabilityStatus, result.Method = "reference_calibrated", "reference-calibrated-ranking"
			result.EvidenceLabel = "库内校准排名"
			result.EvidenceReason = "置信度是参考库内的闭集相对概率。"
		} else {
			result.Method = "uncalibrated-ranking"
			result.EvidenceLabel = "未校准排名"
			result.EvidenceReason = "候选顺序由排名分数决定。"
		}
	}
	for i, id := range d.ModelIDs {
		info := d.models[id]
		candidate := Candidate{Model: id, DisplayName: info.DisplayName, Family: info.Family, FamilyName: info.FamilyName, Score: scores[i]}
		if probabilities != nil {
			candidate.Probability = &probabilities[i]
		}
		result.Results = append(result.Results, candidate)
	}
	slices.SortStableFunc(result.Results, func(a, b Candidate) int { return cmp.Compare(b.Score, a.Score) })
	first := &result.Results[0]
	result.Prediction, result.PredictionName = &first.Model, first.DisplayName
	result.FamilyPrediction, result.FamilyPredictionName = &first.Family, first.FamilyName
	result.Probability, result.RankingScore = first.Probability, &first.Score
	return result
}
