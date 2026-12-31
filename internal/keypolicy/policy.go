package keypolicy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/EJCrystal/PrismLLM-Go/internal/channel"
	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

// Keep the field order and defaults of the Kotlin serializable policy so existing
// channel_key_health fingerprints remain valid across both implementations.
type ruleCondition struct {
	ID                       string   `json:"id"`
	Name                     string   `json:"name"`
	StatusCodes              []int    `json:"statusCodes"`
	StatusCodeAtLeast        *int     `json:"statusCodeAtLeast"`
	BodyPatterns             []string `json:"bodyPatterns"`
	MatchLogic               string   `json:"matchLogic"`
	RequestAction            string   `json:"requestAction"`
	Threshold                int      `json:"threshold"`
	WindowMinutes            int      `json:"windowMinutes"`
	Streak                   bool     `json:"streak"`
	Action                   string   `json:"action"`
	DisableMinutes           *int     `json:"disableMinutes"`
	IncludeTransportFailures bool     `json:"includeTransportFailures"`
}

func (r *ruleCondition) UnmarshalJSON(data []byte) error {
	type wireRule ruleCondition
	parsed := wireRule{StatusCodes: []int{}, BodyPatterns: []string{}, MatchLogic: "AND", RequestAction: "DEFAULT", Threshold: 1, WindowMinutes: 5, Streak: true}
	if err := json.Unmarshal(data, &parsed); err != nil {
		return err
	}
	if parsed.StatusCodes == nil {
		parsed.StatusCodes = []int{}
	}
	if parsed.BodyPatterns == nil {
		parsed.BodyPatterns = []string{}
	}
	*r = ruleCondition(parsed)
	return nil
}

type ruleMatch struct {
	*ruleCondition
	Pattern *string
}

func (r *ruleCondition) match(signal outcomeSignal) *ruleMatch {
	hasStatus := len(r.StatusCodes) > 0 || r.StatusCodeAtLeast != nil
	status := signal.HTTPStatus
	if status == 0 && !isTransportFailure(signal.ErrorCode) {
		return nil
	}
	conditionMet := r.IncludeTransportFailures
	if status != 0 {
		conditionMet = slices.Contains(r.StatusCodes, status) || r.StatusCodeAtLeast != nil && status >= *r.StatusCodeAtLeast
	}
	if len(r.BodyPatterns) == 0 {
		if conditionMet {
			return &ruleMatch{ruleCondition: r}
		}
		return nil
	}
	if r.MatchLogic != "OR" && (hasStatus || r.IncludeTransportFailures) && !conditionMet {
		return nil
	}
	for _, pattern := range r.BodyPatterns {
		compiled, err := regexp.Compile("(?i)" + pattern)
		if err == nil && (signal.Body != "" && compiled.MatchString(signal.Body) || status != 0 && signal.UpstreamCode != "" && compiled.MatchString(signal.UpstreamCode)) {
			return &ruleMatch{ruleCondition: r, Pattern: &pattern}
		}
	}
	if r.MatchLogic == "OR" && conditionMet {
		return &ruleMatch{ruleCondition: r}
	}
	return nil
}

type keyRules struct {
	Enabled  bool            `json:"enabled"`
	Rules    []ruleCondition `json:"rules"`
	Revision int64           `json:"-"` // Old Go health rows used this version instead of the fingerprint.
	Scope    string          `json:"-"`
}

func rulesFor(ctx context.Context, q policyQuerier, ch *channel.Channel) (keyRules, error) {
	policy, err := globalPolicy(ctx, q)
	if err != nil {
		return keyRules{}, err
	}
	data, err := json.Marshal(policy["rules"])
	if err != nil {
		return keyRules{}, err
	}
	global := keyRules{Enabled: policy["enabled"].(bool), Revision: policy["revision"].(int64), Scope: "global"}
	if err := json.Unmarshal(data, &global.Rules); err != nil {
		return keyRules{}, err
	}
	if len(bytes.TrimSpace(ch.KeyDisablePolicy)) == 0 {
		return global, nil
	}
	own := keyRules{Enabled: true, Revision: ch.KeyDisablePolicyRevision, Scope: httpapi.Clip("channel:"+ch.ID, 80)}
	if err := json.Unmarshal(ch.KeyDisablePolicy, &own); err != nil {
		return global, nil
	}
	if own.Rules == nil {
		defaults, err := json.Marshal(defaultKeyPolicyRules())
		if err != nil {
			return keyRules{}, err
		}
		if err := json.Unmarshal(defaults, &own.Rules); err != nil {
			return keyRules{}, err
		}
	}
	if own.Enabled && len(own.Rules) == 0 {
		return global, nil
	}
	if own.Enabled && global.Enabled {
		own.Revision = own.Revision<<32 | global.Revision
		for _, rule := range global.Rules {
			if !slices.ContainsFunc(own.Rules, func(r ruleCondition) bool { return r.ID == rule.ID }) {
				own.Rules = append(own.Rules, rule)
			}
		}
	}
	return own, nil
}

func (p keyRules) match(signal outcomeSignal) *ruleMatch {
	if !p.Enabled || signal.success() {
		return nil
	}
	for i := range p.Rules {
		if hit := p.Rules[i].match(signal); hit != nil {
			return hit
		}
	}
	return nil
}

func (p keyRules) fingerprint() (int64, error) {
	var encoded bytes.Buffer
	encoder := json.NewEncoder(&encoded)
	encoder.SetEscapeHTML(false)
	if err := encoder.Encode(p); err != nil {
		return 0, err
	}
	// Kotlin emits these two code points literally. Skip escaped backslashes so
	// literal JSON pattern text such as \\u2028 keeps its original spelling.
	data := bytes.TrimSuffix(encoded.Bytes(), []byte{'\n'})
	var canonical strings.Builder
	canonical.Grow(len(data))
	for i := 0; i < len(data); i++ {
		if data[i] == '\\' {
			switch {
			case bytes.HasPrefix(data[i:], []byte(`\u2028`)):
				canonical.WriteRune('\u2028')
				i += 5
				continue
			case bytes.HasPrefix(data[i:], []byte(`\u2029`)):
				canonical.WriteRune('\u2029')
				i += 5
				continue
			default:
				canonical.WriteByte(data[i])
				i++
			}
		}
		canonical.WriteByte(data[i])
	}
	digest := sha256.Sum256([]byte(p.Scope + "\x00" + canonical.String()))
	return int64(binary.BigEndian.Uint64(digest[:8]) & (1<<63 - 1)), nil
}
