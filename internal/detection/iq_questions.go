package detection

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/EJCrystal/PrismLLM-Go/internal/admin"
	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

const pelicanPrompt = `请用 SVG 创作一段鹈鹕骑自行车的动画。必须有真实、连续、肉眼可见的动态效果，让车轮转动并表现自然的骑行动作，动画的节奏和细节由你自由设计。清楚表现鹈鹕的特征、自行车结构与骑行姿态，关注构图、比例、配色和细节，让画面美观且协调。场景、视角和艺术风格由你自由发挥。请使用 SVG 原生动画或内嵌 CSS 动画，返回完整、可独立运行、自动播放并循环的 SVG 动画代码，不依赖外部资源。所有可见图形必须直接写在 SVG 标签内，不使用 JavaScript 创建图形，不返回等待脚本填充的空 SVG 容器；动画开始前的静态画面也应有完整主体。`
const candyPrompt = `一只黑色袋子里有苹果、桃子、西瓜三种口味的糖果，糖果有圆形和五角星形两种形状，两种形状可以靠手感区分。各口味与形状的数量如下：

| 形状 | 苹果味 | 桃子味 | 西瓜味 |
| --- | --- | --- | --- |
| 圆形 | 7 | 9 | 8 |
| 五角星形 | 7 | 6 | 4 |

活动开始前先决定一共取出多少颗糖果。最少取出多少颗，才能保证手中一定同时拥有“不同形状的苹果味和桃子味糖果”（即：圆形苹果味 + 五角星形桃子味，或五角星形苹果味 + 圆形桃子味）？

请只返回一个 JSON 对象，不要输出 HTML、Markdown 代码围栏或任何额外文字。格式如下：
{"answer": <整数>, "reason": "<简要推导过程>"}

要求：
1. answer 必须是整数（替换 <整数> 占位符），表示最少需要取出的糖果颗数。
2. reason 用中文简要说明推导过程。
3. 只输出 JSON 本身，不要输出页面、脚本、样式或额外说明。`

func iqTimeout(benchmark string, requested *int) time.Duration {
	ms := 120000
	if benchmark == "pelican" {
		ms = 180000
	}
	ms = config.Int("IQ_TEST_TIMEOUT_MS", ms)
	if requested != nil {
		ms = *requested
	}
	return time.Duration(min(600000, max(1000, ms))) * time.Millisecond
}
func iqBenchmarks(w http.ResponseWriter, r *http.Request) {
	httpapi.JSON(w, 200, []fields{
		{"id": "pelican", "label": "鹈鹕骑行", "summary": "生成可独立运行的鹈鹕骑自行车 SVG 动画。", "prompt": pelicanPrompt,
			"grading": "使用所选判分器分析生成的作品，管理员可复核。", "durationHint": "图形题通常需要 30–120 秒", "defaultTimeoutMs": 180000,
			"maxTimeoutMs": 600000, "effectiveTimeoutMs": iqTimeout("pelican", nil).Milliseconds()},
		{"id": "candy", "label": "糖果测试", "summary": "从题库随机抽题，在本地比对 JSON 答案。", "prompt": candyPrompt,
			"grading": "题库模式按预设答案判分，内置题按 21 判分。", "durationHint": "推理题通常需要 10–60 秒", "defaultTimeoutMs": 120000,
			"maxTimeoutMs": 600000, "effectiveTimeoutMs": iqTimeout("candy", nil).Milliseconds()},
	})
}
func (s *Service) hasJudge(id string) bool {
	_, installed := s.judges.Find(id)
	return installed || id == "local" || id == "manxue" && config.Bool("MANXUE_ENABLED", true)
}

func (s *Service) defaultJudge() string {
	if id := config.String("IQ_DEFAULT_JUDGE", "local"); s.hasJudge(id) {
		return id
	}
	return "local"
}

func (s *Service) iqJudges(w http.ResponseWriter, r *http.Request) {
	judges := []fields{{"id": "local", "label": "本地结构 + 人工", "description": "本地结构检查后由管理员评分。", "builtIn": true, "apiVersion": 1}}
	if config.Bool("MANXUE_ENABLED", true) {
		judges = append(judges, fields{"id": "manxue", "label": "满血AI HTML 分类", "description": "把生成的 HTML 发送到 manxue.ai 分类。", "builtIn": true, "apiVersion": 1})
	}
	for _, p := range s.judges.Plugins {
		judges = append(judges, fields{"id": p.ID, "label": p.DisplayName, "description": p.Description, "builtIn": false, "apiVersion": p.APIVersion})
	}
	httpapi.JSON(w, 200, fields{"judges": judges, "failures": s.judges.Failures, "defaultJudgeId": s.defaultJudge()})
}

type iqQuestion struct {
	ID             int64  `json:"id"`
	Title          string `json:"title"`
	Prompt         string `json:"prompt"`
	AnswerType     string `json:"answerType"`
	ExpectedAnswer string `json:"expectedAnswer"`
	Enabled        bool   `json:"enabled"`
	UpdatedAt      int64  `json:"updatedAt"`
}

var iqNumber = regexp.MustCompile(`^(-?)(0|[1-9]\d*)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$`)

// Use decimal digits and an explicit scale. Rounding a JSON number through
// float64 would allow two different long answers to compare equal.
func iqAnswer(kind, value string) string {
	value = strings.TrimSpace(value)
	if utf8.RuneCountInString(value) > 2000 {
		return ""
	}
	if kind == "text" {
		return value
	}
	match := iqNumber.FindStringSubmatch(value)
	if match == nil || kind != "number" {
		return ""
	}
	exponent, err := strconv.Atoi(cmp.Or(match[4], "0"))
	if err != nil || exponent < -10000 || exponent > 12000 {
		return ""
	}
	scale := len(match[3]) - exponent
	if scale < -10000 || scale > 10000 {
		return ""
	}
	digits := strings.TrimLeft(match[2]+match[3], "0")
	if digits == "" {
		return "0"
	}
	normalized := strings.TrimRight(digits, "0")
	scale -= len(digits) - len(normalized)
	if scale < -10000 {
		return ""
	}
	point := len(normalized) - scale
	switch {
	case scale == 0:
		value = normalized
	case scale < 0 || point < -5:
		value = normalized[:1]
		if len(normalized) > 1 {
			value += "." + normalized[1:]
		}
		value += "E"
		if point > 0 {
			value += "+"
		}
		value += strconv.Itoa(point - 1)
	case point <= 0:
		value = "0." + strings.Repeat("0", -point) + normalized
	default:
		value = normalized[:point] + "." + normalized[point:]
	}
	if len(match[1]+value) > 2000 {
		return ""
	}
	return match[1] + value
}

func (s *Service) iqQuestions(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == "GET" {
		limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
		if err != nil {
			limit = 200
		}
		offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
		rows, err := s.db.QueryContext(ctx, `SELECT json_build_object('id',id,'title',title,'prompt',prompt,'answerType',answer_type,
            'expectedAnswer',expected_answer,'enabled',enabled,'updatedAt',updated_at) FROM iq_questions ORDER BY id DESC LIMIT $1 OFFSET $2`, min(max(limit, 1), 200), max(offset, 0))
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		result, err := store.ReadJSONRows(rows)
		if err != nil {
			httpapi.DBError(w, err)
			return
		}
		httpapi.JSON(w, 200, result)
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if r.Method != "POST" && err != nil {
		httpapi.Fail(w, 400, "invalid_iq_question", "题目 id 无效")
		return
	}
	q := iqQuestion{Enabled: true}
	status := 200
	if r.Method == "DELETE" {
		err = s.db.QueryRowContext(ctx, "DELETE FROM iq_questions WHERE id=$1 RETURNING id", id).Scan(&q.ID)
		status = 204
	} else {
		if !httpapi.Decode(w, r, &q) {
			return
		}
		q.Title, q.Prompt = strings.TrimSpace(q.Title), strings.TrimSpace(q.Prompt)
		q.ExpectedAnswer = iqAnswer(q.AnswerType, q.ExpectedAnswer)
		if q.Title == "" || utf8.RuneCountInString(q.Title) > 120 || q.Prompt == "" || utf8.RuneCountInString(q.Prompt) > 20000 || q.ExpectedAnswer == "" {
			httpapi.Fail(w, 400, "invalid_iq_question", "题目标题、题干或答案无效")
			return
		}
		q.UpdatedAt = time.Now().UnixMilli()
		args := []any{q.Title, q.Prompt, q.AnswerType, q.ExpectedAnswer, q.Enabled, q.UpdatedAt}
		query := `INSERT INTO iq_questions(title,prompt,answer_type,expected_answer,enabled,updated_at) VALUES($1,$2,$3,$4,$5,$6) RETURNING id`
		if r.Method == "PUT" {
			query = `UPDATE iq_questions SET title=$1,prompt=$2,answer_type=$3,expected_answer=$4,enabled=$5,updated_at=$6 WHERE id=$7 RETURNING id`
			args = append(args, id)
		} else {
			status = 201
		}
		err = s.db.QueryRowContext(ctx, query, args...).Scan(&q.ID)
	}
	if errors.Is(err, sql.ErrNoRows) {
		httpapi.Fail(w, 404, "iq_question_not_found", "题目不存在")
		return
	}
	if err != nil {
		httpapi.DBError(w, err)
		return
	}
	admin.Audit(r, "iq.question.update", "question", strconv.FormatInt(q.ID, 10), fields{"questionId": q.ID, "title": q.Title})
	httpapi.JSON(w, status, q)
}

func (s *Service) prepareIQ(ctx context.Context, job *detectionJob) error {
	req := &job.request
	req.Benchmark = strings.ToLower(strings.TrimSpace(req.Benchmark))
	req.Prompt = strings.TrimSpace(req.Prompt)
	if req.Timeout != nil && (*req.Timeout < 1000 || *req.Timeout > 600000) {
		return channel.Issue{Status: 400, Code: "invalid_iq_test_timeout", Message: "检测超时必须在 1000..600000 毫秒之间"}
	}
	if utf8.RuneCountInString(req.Prompt) > 20000 {
		return channel.Issue{Status: 400, Code: "invalid_iq_test", Message: "提示词长度不能超过 20000 个字符"}
	}
	if req.UseQuestionBank && (req.Benchmark != "candy" || req.Prompt != "") {
		return channel.Issue{Status: 400, Code: "invalid_iq_test", Message: "题库模式仅适用于使用默认提示词的糖果测试"}
	}
	switch req.Benchmark {
	case "pelican":
		req.Prompt = cmp.Or(req.Prompt, pelicanPrompt)
		req.JudgeID = cmp.Or(req.JudgeID, s.defaultJudge())
		if !s.hasJudge(req.JudgeID) {
			return channel.Issue{Status: 400, Code: "iq_judge_not_found", Message: "判分器不存在"}
		}
	case "candy":
		req.JudgeID = ""
		req.Prompt = cmp.Or(req.Prompt, candyPrompt)
		if !req.UseQuestionBank {
			return nil
		}
		q := &job.question
		err := s.db.QueryRowContext(ctx, `SELECT id,title,prompt,answer_type,expected_answer FROM iq_questions WHERE enabled ORDER BY random() LIMIT 1`).
			Scan(&q.ID, &q.Title, &q.Prompt, &q.AnswerType, &q.ExpectedAnswer)
		if errors.Is(err, sql.ErrNoRows) {
			return channel.Issue{Status: 400, Code: "iq_question_bank_empty", Message: "没有启用的题目，请先添加或启用题目"}
		}
		if err != nil {
			return err
		}
		req.Prompt = q.Prompt + "\n\n请独立推理，不得联网搜索，不得调用任何工具。只返回一个 JSON 对象，不要输出 HTML 或额外文字。"
		if q.AnswerType == "number" {
			req.Prompt += `格式：{"answer": <数字>, "reason": "简要推导过程"}。answer 必须是数字。`
		} else {
			req.Prompt += `格式：{"answer": "最终答案", "reason": "简要推导过程"}。answer 必须是字符串。`
		}
	default:
		return channel.Issue{Status: 400, Code: "invalid_iq_benchmark", Message: "智商检测题目无效"}
	}
	return nil
}

type iqEvaluation struct {
	verdict, actual, html string
	checks                []fields
	expected, matched     *int
}

func (e *iqEvaluation) check(id, label string, pass bool) {
	e.checks = append(e.checks, fields{"id": id, "label": label, "passed": pass, "decisive": true, "detail": nil})
}
func evaluateCandy(text, kind, expected string) iqEvaluation {
	var payload fields
	for attempt := 0; attempt < 20; attempt++ {
		_, rest, ok := strings.Cut(text, "{")
		if !ok {
			break
		}
		decoder := json.NewDecoder(strings.NewReader("{" + rest))
		decoder.UseNumber()
		if decoder.Decode(&payload) == nil {
			break
		}
		payload = nil
		text = rest
	}
	result := iqEvaluation{verdict: "failed"}
	legacy := kind == ""
	if legacy {
		kind, expected = "number", "21"
	}
	if kind == "number" {
		if n, err := strconv.ParseInt(expected, 10, 32); err == nil {
			v := int(n)
			result.expected = &v
		}
	}
	if answer, ok := payload["answer"].(string); ok {
		result.actual = iqAnswer(kind, answer)
	}
	if number, ok := payload["answer"].(json.Number); ok && kind == "number" {
		result.actual = iqAnswer(kind, number.String())
	}
	if legacy && result.actual != "" {
		// Preserve exact decimal semantics: rounding through float64 could turn a
		// fractional or out-of-range response into a valid built-in answer.
		number, ok := new(big.Rat).SetString(result.actual)
		if !ok || !number.IsInt() {
			result.actual = ""
		} else if _, err := strconv.ParseInt(number.Num().String(), 10, 32); err != nil {
			result.actual = ""
		}
	}
	if result.actual != "" {
		result.verdict = "incorrect"
		if result.actual == iqAnswer(kind, expected) {
			result.verdict = "passed"
			result.matched = result.expected
		}
	}
	result.check("json", "返回可解析的 JSON 对象", payload != nil)
	result.check("answer-type", "answer 类型正确", result.actual != "")
	result.check("answer", "answer 与标准答案一致", result.verdict == "passed")
	return result
}
