// Package fingerprint scores number sequences against the local lm-detector
// reference bank. See models.json for provenance and LICENSE for its MIT terms.
package fingerprint

import (
	"crypto/sha256"
	_ "embed"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
)

//go:embed shared_detector.bin
var binaryBank []byte

//go:embed models.json
var metadata []byte

//go:embed prompt_templates.json
var templates []byte

type span struct {
	Offset int `json:"$f32"`
	Size   int `json:"n"`
}

func (s span) slice(data vector) vector { return data[s.Offset : s.Offset+s.Size] }

type weights []span

func (w weights) rows(data vector) matrix {
	result := make(matrix, len(w))
	for i, s := range w {
		result[i] = s.slice(data)
	}
	return result
}

type preprocessing struct{ Mean, Scale span }

func (p preprocessing) apply(data, values vector) vector {
	result := make(vector, len(values))
	mean, scale := p.Mean.slice(data), p.Scale.slice(data)
	for i, x := range values {
		result[i] = (x - mean[i]) / scale[i]
	}
	return result
}

type features struct {
	Mean         span    `json:"feature_mean"`
	Scale        span    `json:"feature_scale"`
	Basis        weights `json:"nuisance_basis"`
	Centroids    weights
	Environments []weights `json:"environment_centroids"`
}

func (f features) score(data, v vector) (vector, vector) {
	centered := preprocessing{f.Mean, f.Scale}.apply(data, v)
	unit := centered.projected(f.Basis.rows(data)).unit()
	return f.Centroids.rows(data).multiply(unit), centered.unit()
}

type language struct {
	Space, Request, Rules, Start           string
	Openings, Actions, Endings, Separators []string
}
type modelInfo struct {
	ID, Family  string
	DisplayName string `json:"display_name"`
	FamilyName  string `json:"family_name"`
}

type Detector struct {
	ModelIDs    []string `json:"model_ids"`
	BankBuiltAt string   `json:"bank_built_at"`
	Ranker      struct {
		HeadParams []preprocessing `json:"head_params"`
		FullParams []preprocessing `json:"full_params"`
		LDAWeights weights         `json:"lda_weights"`
		LDABias    span            `json:"lda_bias"`
		References []weights
		Bank       struct {
			Hellinger features
			Ordered   features `json:"ordered_blocks"`
		}
		Blend      struct{ Frequency, Positional float64 }
		Positional struct {
			Params  []preprocessing
			Weights weights
			Bias    span
		}
	}
	Calibration struct {
		Schema, Method string
		Tau            float64
		Binding        struct {
			ModelIDs []string `json:"model_ids"`
		}
	}
	SHA256       string
	values       vector
	models       map[string]modelInfo
	languages    []language
	squaredNorms matrix
}

var Load = sync.OnceValues(loadBank)

func loadBank() (*Detector, error) {
	var meta struct {
		Source struct {
			Digest string `json:"detector_sha256"`
		}
		Models []modelInfo
	}
	if err := json.Unmarshal(metadata, &meta); err != nil {
		return nil, err
	}
	d := &Detector{SHA256: fmt.Sprintf("%x", sha256.Sum256(binaryBank)), models: map[string]modelInfo{}}
	if len(binaryBank) < 8 || d.SHA256 != meta.Source.Digest {
		return nil, errors.New("指纹库与元数据不匹配")
	}
	for _, info := range meta.Models {
		d.models[info.ID] = info
	}
	var prompts map[string]language
	if err := json.Unmarshal(templates, &prompts); err != nil {
		return nil, err
	}
	for _, lang := range prompts {
		d.languages = append(d.languages, lang)
	}
	end := 4 + int(binary.LittleEndian.Uint32(binaryBank))
	if end > len(binaryBank) || len(binaryBank)%4 != 0 || len(d.languages) == 0 {
		return nil, errors.New("指纹库格式无效")
	}
	if err := json.Unmarshal(binaryBank[4:end], d); err != nil {
		return nil, err
	}
	// The file stores four separate byte planes of little-endian float32s.
	payload := binaryBank[(end+3)&^3:]
	count := len(payload) / 4
	d.values = make(vector, count)
	for i := range count {
		bits := uint32(payload[i]) | uint32(payload[count+i])<<8 | uint32(payload[2*count+i])<<16 | uint32(payload[3*count+i])<<24
		d.values[i] = float64(math.Float32frombits(bits))
	}
	if len(d.Ranker.References) != len(d.ModelIDs) {
		return nil, errors.New("指纹参考向量数量无效")
	}
	for _, group := range d.Ranker.References {
		if len(group) == 0 {
			return nil, errors.New("指纹参考向量为空")
		}
		norms := make(vector, len(group))
		for i, row := range group {
			if row.Size != 429 || row.Offset < 0 || row.Offset+row.Size > count {
				return nil, errors.New("指纹参考向量维度无效")
			}
			values := row.slice(d.values)
			norms[i] = values.dot(values)
		}
		d.squaredNorms = append(d.squaredNorms, norms)
	}
	return d, nil
}

type Challenge struct {
	Prompt string
	Count  int
}

func (d *Detector) Challenges() []Challenge {
	counts := rand.Perm(41)
	result := make([]Challenge, 3)
	pick := func(list []string) string { return list[rand.IntN(len(list))] }
	for i := range result {
		lang := d.languages[rand.IntN(len(d.languages))]
		n := 292 + counts[i]
		request := strings.NewReplacer("__ACTION__", pick(lang.Actions), "__COUNT__", strconv.Itoa(n)).Replace(lang.Request)
		result[i] = Challenge{strings.Join([]string{pick(lang.Openings), request, lang.Rules, pick(lang.Endings), pick(lang.Separators), lang.Start}, lang.Space), n}
	}
	return result
}

func (d *Detector) transform(parts matrix, params []preprocessing) vector {
	scales := []float64{0.75, 0.25}
	if len(parts) == 4 {
		scales = []float64{0.6, 0.15, 0.125, 0.125}
	}
	var output vector
	for i, part := range parts {
		unit := params[i].apply(d.values, part).unit()
		weight := math.Sqrt(scales[i])
		for _, v := range unit {
			output = append(output, v*weight)
		}
	}
	return output
}

func (d *Detector) baseline(parts matrix) vector {
	bank := d.Ranker.Bank
	marginal, _ := bank.Hellinger.score(d.values, parts[0])
	projected, raw := bank.Ordered.score(d.values, parts[1])
	best := make(vector, len(projected))
	for index, env := range bank.Ordered.Environments {
		scores := env.rows(d.values).multiply(raw)
		for i, score := range scores {
			if index == 0 || score > best[i] {
				best[i] = score
			}
		}
	}
	ordered := blend(best.standard(), projected.standard(), 0.5, 0.5).standard()
	return blend(marginal.standard(), ordered, 0.5, 0.5)
}

func (d *Detector) nearest(samples matrix) vector {
	result := make(vector, len(d.ModelIDs))
	for model, refs := range d.Ranker.References {
		medians := make(vector, len(samples))
		distances := make(vector, len(refs))
		for i, sample := range samples {
			squared := sample.dot(sample)
			for j, ref := range refs {
				distances[j] = max(0, squared+d.squaredNorms[model][j]-2*sample.dot(ref.slice(d.values)))
			}
			slices.Sort(distances)
			medians[i] = -distances[:min(7, len(distances))].mean()
		}
		result[model] = medians.median()
	}
	return result.standard()
}

func (d *Detector) rank(samples [][]int) vector {
	ranker := &d.Ranker
	ldaWeights, ldaBias := ranker.LDAWeights.rows(d.values), ranker.LDABias.slice(d.values)
	posWeights, posBias := ranker.Positional.Weights.rows(d.values), ranker.Positional.Bias.slice(d.values)
	var full, lda, baseline, positional matrix
	for _, sample := range samples {
		parts := frequencyBlocks(sample)
		full = append(full, d.transform(parts, ranker.FullParams))
		head := d.transform(frequencyBlocks(sample[:min(128, len(sample))]), ranker.HeadParams)
		lda = append(lda, blend(ldaWeights.multiply(head), ldaBias, 1, 1).standard())
		baseline = append(baseline, d.baseline(parts))
		input := d.transform(append(parts, kernel(sample), sequenceFeatures(sample)), ranker.Positional.Params)
		positional = append(positional, blend(posWeights.multiply(input), posBias, 1, 1).standard())
	}
	other := blend(d.nearest(full), baseline.mean().standard(), 0.5, 0.5)
	frequency := blend(lda.mean().standard(), other, 0.5, 0.5).standard()
	return blend(frequency, positional.mean().standard(), ranker.Blend.Frequency, ranker.Blend.Positional)
}

func (d *Detector) calibrate(scores vector) vector {
	c := d.Calibration
	if c.Schema != "shared-confidence-v2" || c.Method != "ranking-temperature" || !slices.Equal(c.Binding.ModelIDs, d.ModelIDs) || c.Tau < 0.001 || c.Tau > 1000 {
		return nil
	}
	maximum := slices.Max(scores)
	out := make(vector, len(scores))
	sum := 0.0
	for i, score := range scores {
		out[i] = math.Exp(c.Tau * (score - maximum))
		sum += out[i]
	}
	for i := range out {
		out[i] /= sum
	}
	return out
}
