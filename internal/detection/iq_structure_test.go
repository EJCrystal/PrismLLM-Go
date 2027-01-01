package detection

import (
	"fmt"
	"testing"
)

// TestPelicanStylesheetBackgrounds checks that only selectors matching the HTML
// wrapper count as scenery drawn outside the SVG coordinate system.
func TestPelicanStylesheetBackgrounds(t *testing.T) {
	for _, test := range []struct {
		name, css, body string
		passed          bool
	}{
		{"painted class", ".hill{background:#0a0}", `<div class="hill"><svg><animate/></svg></div>`, false},
		{"similar class", ".hillside{background:#0a0}", `<div class="hill"><svg><animate/></svg></div>`, true},
		{"descendant mismatch", ".hill .cloud{background:#0a0}", `<div class="hill"><svg><animate/></svg></div>`, true},
		{"matched ancestor", ".scene .hill{background-color:#0a0}", `<main class="scene"><div class="hill"><svg><animate/></svg></div></main>`, false},
		{"missing ancestor", ".scene .hill{background-color:#0a0}", `<div class="hill"><svg><animate/></svg></div>`, true},
		{"matched sibling", ".marker + .hill{background-image:linear-gradient(#fff,#0a0)}", `<p class="marker"></p><div class="hill"><svg><animate/></svg></div>`, false},
		{"missing sibling", ".marker + .hill{background:#0a0}", `<div class="hill"><svg><animate/></svg></div>`, true},
		{"transparent stylesheet", ".hill{background-color:transparent}", `<div class="hill"><svg><animate/></svg></div>`, true},
		{"clearing declaration", ".hill{background:none}", `<div class="hill"><svg><animate/></svg></div>`, true},
		{"selector list", ".unrelated, main > .hill{background:#0a0}", `<main><div class="hill"><svg><animate/></svg></div></main>`, false},
		{"foreign object", ".hill{background:#0a0}", `<svg><foreignObject><div class="hill"></div></foreignObject><animate/></svg>`, true},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := analyzePelican(fmt.Sprintf("<html><head><style>%s</style></head><body>%s</body></html>", test.css, test.body))
			for _, check := range result.checks {
				if check["id"] == "single-scene" {
					if check["passed"] != test.passed {
						t.Fatalf("single-scene = %v, want %v: %v", check["passed"], test.passed, check["detail"])
					}
					return
				}
			}
			t.Fatal("missing single-scene check")
		})
	}
}
