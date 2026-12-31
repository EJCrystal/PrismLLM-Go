package channel

import (
	"encoding/json"
	"net/url"
	"regexp"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
)

func KnownProtocol(p string) bool {
	return p == "chat_completions" || p == "responses" || p == "messages" || p == "gemini"
}
func KnownAuth(v string) bool { return v == "bearer" || v == "anthropic" || v == "google" }
func ValidBaseURL(v string) bool {
	u, err := url.Parse(v)
	return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && u.RawQuery == "" && u.Fragment == "" && len(v) <= 500
}

var policyRuleID = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

func ValidPolicy(policy map[string]any) bool {
	var p struct {
		Enabled *bool
		Rules   []struct {
			ID, Name, Action, MatchLogic, RequestAction string
			StatusCodes                                 []int
			StatusCodeAtLeast                           *int
			BodyPatterns                                []string
			Threshold, WindowMinutes                    int
			DisableMinutes                              *int
			IncludeTransportFailures                    bool
		}
	}
	data, _ := json.Marshal(policy)
	if json.Unmarshal(data, &p) != nil || p.Enabled == nil || *p.Enabled && len(p.Rules) == 0 || len(p.Rules) > 100 {
		return false
	}
	seen := map[string]bool{}
	for _, rule := range p.Rules {
		if !policyRuleID.MatchString(rule.ID) || seen[rule.ID] || !httpapi.ValidName(rule.Name) {
			return false
		}
		seen[rule.ID] = true
		if rule.Threshold < 1 || rule.Threshold > 1000 || rule.WindowMinutes < 1 || rule.WindowMinutes > 1440 {
			return false
		}
		if rule.Action != "TEMPORARY" && rule.Action != "PERMANENT" && rule.Action != "NONE" {
			return false
		}
		if (rule.Action == "TEMPORARY") != (rule.DisableMinutes != nil) || rule.DisableMinutes != nil && *rule.DisableMinutes < 1 {
			return false
		}
		if len(rule.BodyPatterns)+len(rule.StatusCodes) == 0 && rule.StatusCodeAtLeast == nil && !rule.IncludeTransportFailures {
			return false
		}
		for _, pattern := range rule.BodyPatterns {
			if _, err := regexp.Compile(pattern); err != nil || pattern == "" {
				return false
			}
		}
		if rule.StatusCodeAtLeast != nil {
			rule.StatusCodes = append(rule.StatusCodes, *rule.StatusCodeAtLeast)
		}
		for _, status := range rule.StatusCodes {
			if status < 100 || status > 599 {
				return false
			}
		}
	}
	return true
}
