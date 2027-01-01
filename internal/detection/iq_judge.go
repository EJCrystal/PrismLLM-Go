package detection

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/extension"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

type iqJudge struct {
	name, verdict, label, reason string
	score                        *float64
	details                      map[string]string
	checkedAt                    int64
}

func (s *Service) judgePelican(ctx context.Context, id, model string, work iqEvaluation) iqJudge {
	zero := 0.0
	plugin, installed := s.judges.Find(id)
	judge := iqJudge{name: "本地结构 + 人工", verdict: "failed", label: "无法判定", reason: "模型未返回可识别的 HTML"}
	if installed {
		judge.name = plugin.DisplayName
	} else if id == "manxue" {
		judge.name = "满血AI HTML 分类"
	}
	switch {
	case work.html == "":
	case installed:
		judge = s.judgePlugin(ctx, plugin, model, work)
	case id == "manxue":
		judge = s.judgeManxue(ctx, work.html)
	case work.verdict == "failed":
		judge.score = &zero
		judge.reason = "未生成可解析的 HTML/SVG。"
	case work.verdict == "incorrect":
		judge.verdict, judge.label, judge.reason, judge.score = "incorrect", "结构未通过", "本地结构检查未全部通过。", &zero
	default:
		judge.verdict, judge.label, judge.reason = "review", "结构通过，待人工评分", "请结合预览人工确认鹈鹕与自行车是否可辨。"
	}
	if id == "local" {
		judge.details = map[string]string{"mode": "structure"}
	}
	judge.checkedAt = time.Now().UnixMilli()
	return judge
}

// judgePlugin sends only the generated work and local diagnostics to the judge.
func (s *Service) judgePlugin(parent context.Context, plugin extension.Plugin, model string, work iqEvaluation) iqJudge {
	ctx, cancel := context.WithTimeout(parent, config.Milliseconds("IQ_JUDGE_TIMEOUT_MS", 60000))
	defer cancel()
	req := fields{"benchmark": "pelican", "model": model, "html": work.html, "structure": fields{
		"checks": work.checks, "htmlPresent": work.html != "", "svgPresent": iqSVG.MatchString(work.html),
		"animationPresent": iqAnimation.MatchString(work.html), "selfContained": !iqExternal.MatchString(work.html),
	}}
	var reply struct {
		Verdict, Label, Reason string
		Score                  *float64
		Details                map[string]string
	}
	err := s.judges.Call(ctx, plugin, req, &reply)
	if err != nil || !slices.Contains([]string{"passed", "incorrect", "review", "failed"}, reply.Verdict) ||
		reply.Score != nil && (*reply.Score < 0 || *reply.Score > 100) || strings.ContainsRune(reply.Label+reply.Reason, 0) {
		return iqJudge{name: plugin.DisplayName, verdict: "failed", label: "无法判定", reason: "判分器调用失败或返回结果无效"}
	}
	return iqJudge{name: plugin.DisplayName, verdict: reply.Verdict, label: httpapi.Clip(cmp.Or(reply.Label, reply.Verdict), 120),
		reason: httpapi.Clip(reply.Reason, 500), score: reply.Score, details: reply.Details}
}

type manxueAssessment struct{ Quality, Label, Reason, Source string }

func (s *Service) judgeManxue(parent context.Context, document string) iqJudge {
	timeout := min(config.Milliseconds("IQ_JUDGE_TIMEOUT_MS", 60000), config.Milliseconds("MANXUE_TIMEOUT_MS", 60000))
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	judge := iqJudge{name: "满血AI HTML 分类", verdict: "review", label: "无法判定", details: map[string]string{"quality": "unknown"}}
	assessment, err := s.manxueAssessment(ctx, document)
	if err != nil {
		judge.reason = "无法完成满血判分"
		if ctx.Err() != nil {
			judge.reason = "满血判分超时"
		}
		return judge
	}
	judge.reason = httpapi.Clip(assessment.Reason, 500)
	if assessment.Source != "" {
		judge.details["source"] = httpapi.Clip(assessment.Source, 200)
	}
	score := 0.0
	switch assessment.Quality {
	case "normal":
		score = 100
		judge.verdict, judge.label, judge.score = "passed", "正常", &score
		judge.details["quality"] = "normal"
	case "degraded":
		judge.verdict, judge.label, judge.score = "incorrect", "疑似降智", &score
		judge.details["quality"] = "degraded"
	}
	judge.label = httpapi.Clip(cmp.Or(assessment.Label, judge.label), 120)
	return judge
}

func (s *Service) manxueAssessment(ctx context.Context, document string) (manxueAssessment, error) {
	// The HTML-only classification API requires placeholders for model access.
	// Never send the channel URL, credentials or request headers to this service.
	payload, err := json.Marshal(fields{"benchmark": "html", "html": document, "model": "gpt-6-astra", "api_key": "not-used", "base_url": "https://api.example.com/v1"})
	if err != nil {
		return manxueAssessment{}, err
	}
	base := strings.TrimRight(config.String("MANXUE_API_BASE_URL", "https://manxue.ai"), "/") + "/api/v1/tests"
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, base, bytes.NewReader(payload))
	if err != nil {
		return manxueAssessment{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	var taskID string
	for {
		response, err := s.judgeClient.Do(req)
		if err != nil {
			return manxueAssessment{}, err
		}
		var reply struct {
			ID, Status string
			Assessment *manxueAssessment
		}
		err = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&reply)
		response.Body.Close()
		if response.StatusCode/100 != 2 || err != nil || reply.Status == "failed" || reply.Status == "cancelled" {
			return manxueAssessment{}, fmt.Errorf("classification failed (HTTP %d)", response.StatusCode)
		}
		if reply.Assessment != nil {
			return *reply.Assessment, nil
		}
		if taskID == "" {
			taskID = reply.ID
		}
		if taskID == "" || reply.Status == "succeeded" {
			return manxueAssessment{}, fmt.Errorf("classification returned no assessment")
		}
		select {
		case <-ctx.Done():
			return manxueAssessment{}, ctx.Err()
		case <-time.After(1500 * time.Millisecond):
		}
		req, err = http.NewRequestWithContext(ctx, http.MethodGet, base+"/"+url.PathEscape(taskID), nil)
		if err != nil {
			return manxueAssessment{}, err
		}
	}
}
