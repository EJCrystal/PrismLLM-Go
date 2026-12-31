package protocol

import "strings"

// ResponsesOutcome describes an upstream Responses terminal result. An empty
// code indicates completion or a nonterminal event, depending on Terminal.
type ResponsesOutcome struct {
	Terminal    bool
	Code        string
	OutputLimit bool
}

// ResponsesTerminal classifies Responses event envelopes or a standalone JSON response.
func ResponsesTerminal(root map[string]any, event bool) ResponsesOutcome {
	response := obj(root["response"])
	if response == nil {
		response = root
	}
	outcome := ResponsesOutcome{Terminal: true}
	switch str(root["type"]) {
	case "response.failed", "error":
		outcome.Code = "responses_failed"
	case "response.incomplete":
		outcome.Code = "responses_incomplete"
	case "response.cancelled", "response.canceled":
		outcome.Code = "responses_cancelled"
	default:
		if typ := str(root["type"]); event && typ != "response.completed" && typ != "response.done" {
			return ResponsesOutcome{}
		}
		if (root["type"] == "response.completed" || root["type"] == "response.done") && root["error"] != nil {
			outcome.Code = "responses_failed"
			break
		}
		switch str(response["status"]) {
		case "cancelled", "canceled":
			outcome.Code = "responses_cancelled"
		case "incomplete", "queued", "in_progress":
			outcome.Code = "responses_incomplete"
		case "", "completed":
			if response["error"] != nil || response["type"] == "error" {
				outcome.Code = "responses_failed"
			}
		default:
			outcome.Code = "responses_failed"
		}
	}
	outcome.OutputLimit = outcome.Code == "responses_incomplete" && root["error"] == nil && response["error"] == nil &&
		obj(response["incomplete_details"])["reason"] == "max_output_tokens"
	return outcome
}

// ResponsesFailure extracts the error shared by SSE and WebSocket Responses events.
func ResponsesFailure(root map[string]any) (detail map[string]any, code string, rateLimited bool) {
	detail = obj(obj(root["response"])["error"])
	if detail == nil {
		detail = obj(root["error"])
	}
	if detail == nil && root["type"] == "error" {
		detail = root
	}
	code = strings.TrimSpace(str(detail["code"]))
	typ := strings.TrimSpace(str(detail["type"]))
	for _, value := range []string{code, typ} {
		switch strings.ToLower(value) {
		case "rate_limit_exceeded", "rate_limit_error":
			rateLimited = true
		}
	}
	return detail, first(code, typ), rateLimited
}
