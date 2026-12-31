package protocol

import (
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"strings"
)

func Request(from, to, model string, body []byte) ([]byte, error) {
	return Converter{}.Request(from, to, model, body)
}

// Request converts a client request to the selected upstream. For Gemini the
// caller supplies stream from the URL. Both URL fields are removed on output.
func (c Converter) Request(from, to, model string, body []byte) ([]byte, error) {
	if !valid(from) || !valid(to) {
		return nil, unsupported("protocol")
	}
	in, err := decode(body)
	if err != nil {
		return nil, err
	}
	out := in
	if from != to {
		if err := validateRequest(from, in); err != nil {
			return nil, err
		}
		out = object{}
		if err := translateTools(from, to, in, out); err != nil {
			return nil, err
		}
		if err := translateSettings(from, to, in, out); err != nil {
			return nil, err
		}
		if err := c.translateTurns(from, to, in, out); err != nil {
			return nil, err
		}
	}
	if to == Gemini {
		delete(out, "model")
		delete(out, "stream")
	} else {
		out["model"] = model
	}
	if to == Chat && out["stream"] == true {
		options := obj(out["stream_options"])
		if options == nil {
			options = object{}
		}
		options["include_usage"] = true
		out["stream_options"] = options
	}
	return json.Marshal(out)
}

var requestFields = map[string][]string{
	Chat:      strings.Fields("model messages stream temperature top_p max_tokens max_completion_tokens stop user reasoning_effort response_format tools tool_choice parallel_tool_calls stream_options prompt_cache_key client_metadata"),
	Responses: strings.Fields("model input instructions stream temperature top_p max_output_tokens user reasoning text tools tool_choice parallel_tool_calls metadata store include truncation prompt_cache_key client_metadata"),
	Messages:  strings.Fields("model messages system stream temperature top_p max_tokens stop_sequences metadata tools tool_choice thinking prompt_cache_key client_metadata"),
	Gemini:    strings.Fields("contents systemInstruction stream generationConfig tools toolConfig safetySettings cachedContent prompt_cache_key client_metadata"),
}
var geminiFields = strings.Fields("maxOutputTokens temperature topP topK stopSequences seed frequencyPenalty presencePenalty responseLogprobs logprobs responseMimeType responseJsonSchema thinkingConfig candidateCount responseModalities")

func validateRequest(from string, in object) error {
	for field := range in {
		if !slices.Contains(requestFields[from], field) {
			return unsupported("request." + field)
		}
	}
	for key := range obj(in["metadata"]) {
		if key != "user_id" {
			return unsupported("metadata." + key)
		}
	}
	switch from {
	case Responses:
		if in["store"] != nil && in["store"] != false {
			return unsupported("store")
		}
		if in["include"] != nil && (list(in["include"]) == nil || len(list(in["include"])) != 0) {
			return unsupported("include")
		}
		if in["truncation"] != nil && in["truncation"] != "disabled" {
			return unsupported("truncation")
		}
	case Gemini:
		if in["cachedContent"] != nil {
			return unsupported("cachedContent")
		}
		if len(list(in["safetySettings"])) != 0 {
			return unsupported("safetySettings")
		}
		cfg := obj(in["generationConfig"])
		for field := range cfg {
			if !slices.Contains(geminiFields, field) {
				return unsupported("generationConfig." + field)
			}
		}
		if len(list(cfg["responseModalities"])) != 0 {
			return unsupported("generationConfig.responseModalities")
		}
		if cfg["candidateCount"] != nil && num(cfg["candidateCount"]) != 1 {
			return unsupported("generationConfig.candidateCount")
		}
	}
	return nil
}

var budgets = map[string]int64{"none": 0, "minimal": 1024, "low": 1024, "medium": 4096, "high": 8192, "xhigh": 16384, "max": 16384}

func budgetEffort(budget int64) string {
	switch {
	case budget < 0:
		return "medium"
	case budget == 0:
		return "none"
	case budget <= 1024:
		return "low"
	case budget <= 4096:
		return "medium"
	case budget <= 8192:
		return "high"
	case budget <= 16384:
		return "xhigh"
	default:
		return "max"
	}
}
func effortOf(from string, in object) string {
	switch from {
	case Chat:
		return str(in["reasoning_effort"])
	case Responses:
		return str(obj(in["reasoning"])["effort"])
	case Messages:
		thinking := obj(in["thinking"])
		if thinking["type"] == "disabled" {
			return "none"
		}
		if effort := str(thinking["effort"]); effort != "" {
			return effort
		}
		if thinking["budget_tokens"] != nil {
			return budgetEffort(num(thinking["budget_tokens"]))
		}
	case Gemini:
		config := obj(obj(in["generationConfig"])["thinkingConfig"])
		if level := str(config["thinkingLevel"]); level != "" {
			return strings.ToLower(level)
		}
		if config["thinkingBudget"] != nil {
			return budgetEffort(num(config["thinkingBudget"]))
		}
		if config["includeThoughts"] == true {
			return "medium"
		}
	}
	return ""
}

func translateSettings(from, to string, in, out object) error {
	temperature, topP := in["temperature"], in["top_p"]
	stop := in["stop"]
	limitField := "max_tokens"
	if in[limitField] == nil && in["max_completion_tokens"] != nil {
		limitField = "max_completion_tokens"
	}
	if from == Responses {
		limitField = "max_output_tokens"
	}
	if from == Messages {
		stop = in["stop_sequences"]
	}
	limit := in[limitField]
	if from == Gemini {
		cfg := obj(in["generationConfig"])
		limitField = "generationConfig.maxOutputTokens"
		temperature, topP, limit, stop = cfg["temperature"], cfg["topP"], cfg["maxOutputTokens"], cfg["stopSequences"]
		if cfg["topK"] != nil && to != Messages {
			return unsupported("generationConfig.topK")
		}
		put(out, "top_k", cfg["topK"])
		for k, field := range map[string]string{"seed": "seed", "frequencyPenalty": "frequency_penalty", "presencePenalty": "presence_penalty", "responseLogprobs": "logprobs", "logprobs": "top_logprobs"} {
			if cfg[k] != nil && to != Chat {
				return unsupported("generationConfig." + k)
			}
			put(out, field, cfg[k])
		}
	}
	if _, ok := stop.(string); ok {
		stop = []any{stop}
	}
	user := first(str(in["user"]), str(obj(in["metadata"])["user_id"]))
	if to != Gemini {
		put(out, "temperature", temperature)
		put(out, "top_p", topP)
		put(out, "stream", in["stream"])
		if user != "" {
			if to == Messages {
				out["metadata"] = object{"user_id": user}
			} else {
				out["user"] = user
			}
		}
	}
	effort := effortOf(from, in)
	budget, known := budgets[effort]
	if effort != "" && !known {
		return unsupported("reasoning_effort")
	}
	switch to {
	case Chat:
		put(out, "max_tokens", limit)
		put(out, "stop", stop)
		if effort != "" {
			out["reasoning_effort"] = effort
		}
	case Responses:
		if stop != nil {
			return unsupported("stop/stop_sequences")
		}
		put(out, "max_output_tokens", limit)
		put(out, "prompt_cache_key", in["prompt_cache_key"])
		if effort != "" {
			out["reasoning"] = object{"effort": effort}
		}
		thinking := obj(in["thinking"])
		if out["tools"] != nil && (budget > 0 || thinking != nil && thinking["type"] != "disabled") {
			out["include"] = []string{"reasoning.encrypted_content"}
		}
	case Messages:
		put(out, "stop_sequences", stop)
		maxTokens := num(limit)
		if limit == nil {
			maxTokens = max(int64(4096), budget+1)
		}
		if effort == "none" {
			out["thinking"] = object{"type": "disabled"}
		}
		if budget > 0 {
			if maxTokens <= 1024 {
				return errors.New(limitField + " must exceed 1024 with thinking enabled")
			}
			out["thinking"] = object{"type": "enabled", "budget_tokens": min(budget, maxTokens-1)}
		}
		out["max_tokens"] = maxTokens
	case Gemini:
		cfg := object{}
		put(cfg, "maxOutputTokens", limit)
		put(cfg, "temperature", temperature)
		put(cfg, "topP", topP)
		put(cfg, "stopSequences", stop)
		if effort != "" {
			cfg["thinkingConfig"] = object{"thinkingBudget": budget, "includeThoughts": budget != 0}
		}
		out["generationConfig"] = cfg
	}
	if err := translateFormat(from, to, in, out); err != nil {
		return err
	}
	if to == Gemini && len(obj(out["generationConfig"])) == 0 {
		delete(out, "generationConfig")
	}
	return nil
}

func translateFormat(from, to string, in, out object) error {
	var format object
	path := "response_format"
	switch from {
	case Chat:
		format = obj(in[path])
		if format["type"] == "json_schema" {
			format = maps.Clone(obj(format["json_schema"]))
			if format == nil {
				return unsupported("response_format.json_schema")
			}
			format["type"] = "json_schema"
		}
	case Responses:
		format = obj(obj(in["text"])["format"])
		path = "text.format"
	case Gemini:
		cfg := obj(in["generationConfig"])
		path = "generationConfig.responseMimeType"
		switch str(cfg["responseMimeType"]) {
		case "", "text/plain":
			return nil
		case "application/json":
			format = object{"type": "json_object"}
			if cfg["responseJsonSchema"] != nil {
				format = object{"type": "json_schema", "name": "response", "schema": cfg["responseJsonSchema"]}
			}
		default:
			return unsupported(path)
		}
	}
	if format == nil {
		return nil
	}
	switch format["type"] {
	case "text", "json_object", "json_schema":
	default:
		return unsupported(path)
	}
	switch to {
	case Messages:
		return unsupported(path)
	case Chat:
		if format["type"] == "json_schema" {
			schema := maps.Clone(format)
			delete(schema, "type")
			format = object{"type": "json_schema", "json_schema": schema}
		}
		out["response_format"] = format
	case Responses:
		out["text"] = object{"format": format}
	case Gemini:
		if format["type"] != "text" {
			cfg := obj(out["generationConfig"])
			cfg["responseMimeType"] = "application/json"
			put(cfg, "responseJsonSchema", format["schema"])
		}
	}
	return nil
}
