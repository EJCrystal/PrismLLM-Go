package detection

import "testing"

// TestLegacyCandyRequiresInt32 preserves the built-in candy benchmark's integer
// contract without restricting numeric questions from the question bank.
func TestLegacyCandyRequiresInt32(t *testing.T) {
	for _, test := range []struct {
		answer, verdict string
	}{
		{"21", "passed"},
		{"21.0", "passed"},
		{"2.1e1", "passed"},
		{`"21"`, "passed"},
		{`"21.0"`, "passed"},
		{`"2.1e1"`, "passed"},
		{"20", "incorrect"},
		{"2147483647", "incorrect"},
		{"-2147483648", "incorrect"},
		{"2147483640", "incorrect"},
		{"21.5", "failed"},
		{"2147483648", "failed"},
		{"-2147483649", "failed"},
		{"21.00000000000000000001", "failed"},
		{"2.147483648e9", "failed"},
		{"null", "failed"},
	} {
		t.Run(test.answer, func(t *testing.T) {
			result := evaluateCandy(`{"answer":`+test.answer+`}`, "", "")
			if result.verdict != test.verdict {
				t.Fatalf("verdict = %q, want %q (actual=%q)", result.verdict, test.verdict, result.actual)
			}
			if result.expected == nil || *result.expected != 21 {
				t.Fatalf("missing built-in expected answer: %+v", result)
			}
			if test.verdict == "failed" && result.checks[1]["passed"] != false {
				t.Fatalf("invalid integer passed answer-type: %v", result.checks)
			}
		})
	}
}

// TestQuestionBankCandyKeepsDecimalAnswers ensures question-bank numbers retain
// arbitrary precision and do not inherit the legacy benchmark's int32 limit.
func TestQuestionBankCandyKeepsDecimalAnswers(t *testing.T) {
	for _, answer := range []string{"21.5", "2147483648", "21.00000000000000000001"} {
		result := evaluateCandy(`{"answer":`+answer+`}`, "number", answer)
		if result.verdict != "passed" {
			t.Fatalf("question-bank answer %s: got %q", answer, result.verdict)
		}
	}
}
