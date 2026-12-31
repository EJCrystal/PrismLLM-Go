package fingerprint

import (
	"encoding/json"
	"math"
	"os"
	"testing"
)

// Reuse the original detector fixtures so changes to feature order, scaling
// or the float bank layout cannot silently produce plausible but wrong ranks.
func TestDetectorReferenceSamples(t *testing.T) {
	detector, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range []string{"real_samples", "gpt62_samples"} {
		raw, err := os.ReadFile("testdata/" + file + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var data []struct {
			Output
			Model string
		}
		if err = json.Unmarshal(raw, &data); err != nil {
			t.Fatal(err)
		}
		groups := map[string][]Output{}
		for _, item := range data {
			if file == "real_samples" {
				item.Model = "claude-sonnet-4.6"
			}
			groups[item.Model] = append(groups[item.Model], item.Output)
		}
		for model, outputs := range groups {
			result := detector.Analyze(outputs)
			if result.Decision != "scored" || result.Used != 3 || len(result.Results) != len(detector.ModelIDs) || result.Probability == nil {
				t.Fatalf("%s: %s, %d valid samples", model, result.Decision, result.Used)
			}
			if *result.Prediction != model || *result.Probability < 0.99 {
				t.Errorf("expected %s, got %s at %g", model, *result.Prediction, *result.Probability)
			}
			if file == "real_samples" && (math.Abs(result.Sequence.Autocorrelation+0.6536161598919696) > 1e-9 || *result.RankingScore < 5) {
				t.Errorf("sequence %+v, score %g", result.Sequence, *result.RankingScore)
			}
			partial := detector.Analyze(outputs[:1])
			if partial.Decision != "partial" || partial.Probability != nil {
				t.Errorf("unexpected partial result %s", partial.Decision)
			}
		}
	}
}
