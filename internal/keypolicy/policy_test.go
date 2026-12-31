package keypolicy

import (
	"encoding/json"
	"testing"

	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
)

func TestKotlinPolicyFingerprints(t *testing.T) {
	const global = `{"id":"credential_failed","name":"凭据失效","statusCodes":[401],"threshold":2,"action":"PERMANENT","requestAction":"FAIL_FAST"}`
	const override = `{"id":"html","name":"<x>&',\\u2028\u2028\u2029","bodyPatterns":["a<.*>z"],"action":"NONE"}`
	defaults, err := json.Marshal(defaultKeyPolicyRules())
	if err != nil {
		t.Fatal(err)
	}
	// Fingerprints emitted by d9db4dc6 KeyDisableRules.kt and kotlinx.serialization.
	for _, fixture := range []struct {
		name, scope, rules string
		fingerprint        int64
	}{
		{"global", "global", "[" + global + "]", 7162473028408651213},
		{"merged", "channel:channel", "[" + override + "," + global + "]", 341677176778658571},
		{"defaults", "global", string(defaults), 9178328228007921267},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			policy := keyRules{Enabled: true, Scope: fixture.scope}
			if err := json.Unmarshal([]byte(fixture.rules), &policy.Rules); err != nil {
				t.Fatal(err)
			}
			got, err := policy.fingerprint()
			if err != nil || got != fixture.fingerprint {
				t.Fatalf("fingerprint = %d (%v), want %d", got, err, fixture.fingerprint)
			}
		})
	}
}

func TestSignalForCompleteResponsesAndProbe(t *testing.T) {
	attempt := &requestlog.Attempt{
		StatusCode: 200, Committed: true, ErrorCode: "responses_failed",
		UpstreamErrorStatusCode: 429, Forwarding: &requestlog.Forwarding{Transport: "http"},
	}
	if signal, record := signalForAttempt(attempt, "semantic failure", false); !record || !signal.success() {
		t.Fatalf("complete HTTP JSON should be a successful outcome: %+v, recorded %t", signal, record)
	}
	attempt.Forwarding.Transport = "sse"
	if signal, record := signalForAttempt(attempt, "semantic failure", false); !record || signal.success() || signal.HTTPStatus != 200 {
		t.Fatalf("stream error should retain its actual HTTP status: %+v, recorded %t", signal, record)
	}
	attempt.ErrorCode = "protocol_conversion_failed"
	if _, record := signalForAttempt(attempt, "", false); record {
		t.Fatal("conversion failure should be ignored for an active key")
	}
	if signal, record := signalForAttempt(attempt, "", true); !record || !signal.success() {
		t.Fatalf("conversion failure after upstream HTTP 200 should confirm a probe: %+v, recorded %t", signal, record)
	}
}
