package protocol

import (
	"fmt"
	"strings"
)

// Some Responses clients declare tools inline in the input array. Merge the
// functions namespace with top-level tools without changing precedence.
func responseTools(in object) []any {
	tools := list(in["tools"])
	seen := map[string]bool{}
	key := func(v any) string { return first(str(obj(v)["name"]), "#"+str(obj(v)["type"])) }
	for _, v := range tools {
		seen[key(v)] = true
	}
	for _, value := range list(in["input"]) {
		item := obj(value)
		if item["type"] != "additional_tools" {
			continue
		}
		for _, v := range list(item["tools"]) {
			candidates := []any{v}
			if obj(v)["type"] == "namespace" && obj(v)["name"] == "functions" {
				candidates = list(obj(v)["tools"])
			}
			for _, candidate := range candidates {
				if !seen[key(candidate)] {
					tools = append(tools, candidate)
					seen[key(candidate)] = true
				}
			}
		}
	}
	return tools
}

func translateTools(from, to string, in, out object) error {
	tools := list(in["tools"])
	if tools == nil && in["tools"] != nil {
		return unsupported("tools")
	}
	if from == Responses {
		tools = responseTools(in)
	}
	var converted []object
	for i, v := range tools {
		tool := obj(v)
		path := fmt.Sprintf("tools[%d]", i)
		declarations := []any{tool}
		switch from {
		case Chat:
			if tool["type"] != "function" {
				return unsupported(path + ".type")
			}
			declarations = []any{tool["function"]}
		case Responses:
			if tool["type"] != "function" {
				return unsupported(path + ".type")
			}
		case Messages:
			if tool["type"] != nil && tool["type"] != "custom" {
				return unsupported(path + ".type")
			}
		case Gemini:
			if len(tool) != 1 || list(tool["functionDeclarations"]) == nil {
				return unsupported(path + ".functionDeclarations")
			}
			declarations = list(tool["functionDeclarations"])
		}
		for _, decl := range declarations {
			spec := obj(decl)
			if str(spec["name"]) == "" {
				return unsupported(path + ".name")
			}
			params := spec["parameters"]
			if from == Messages {
				params = spec["input_schema"]
			}
			if from == Gemini && spec["parametersJsonSchema"] != nil {
				params = spec["parametersJsonSchema"]
			}
			if params == nil {
				params = object{"type": "object"}
			}
			convertedTool := object{"name": spec["name"]}
			put(convertedTool, "description", spec["description"])
			switch to {
			case Messages:
				convertedTool["input_schema"] = params
			case Chat, Responses:
				convertedTool["parameters"] = params
				put(convertedTool, "strict", spec["strict"])
				if to == Chat {
					convertedTool = object{"type": "function", "function": convertedTool}
				} else {
					convertedTool["type"] = "function"
				}
			case Gemini:
				schema, err := geminiSchema(params)
				if err != nil {
					return fmt.Errorf("%s.parameters: %w", path, err)
				}
				convertedTool["parameters"] = schema
			}
			converted = append(converted, convertedTool)
		}
	}
	if len(converted) > 0 {
		if to == Gemini {
			converted = []object{{"functionDeclarations": converted}}
		}
		out["tools"] = converted
	}
	return translateChoice(from, to, in, out)
}

func translateChoice(from, to string, in, out object) error {
	value := in["tool_choice"]
	choice := obj(value)
	mode := first(str(value), str(choice["type"]))
	name := first(str(choice["name"]), str(obj(choice["function"])["name"]))
	parallel := in["parallel_tool_calls"]
	if from == Messages && choice["disable_parallel_tool_use"] == true {
		parallel = false
	}
	if from == Gemini {
		cfg := obj(obj(in["toolConfig"])["functionCallingConfig"])
		mode = strings.ToLower(str(cfg["mode"]))
		names := list(cfg["allowedFunctionNames"])
		if len(names) > 1 {
			return unsupported("toolConfig.functionCallingConfig.allowedFunctionNames")
		}
		if len(names) == 1 {
			name = str(names[0])
		}
	}
	switch mode {
	case "any":
		mode = "required"
	case "function", "tool":
		if name == "" {
			return unsupported("tool_choice.name")
		}
		mode = "required"
	case "", "none", "auto", "required":
	default:
		return unsupported("tool_choice")
	}
	if to == Chat || to == Responses {
		put(out, "parallel_tool_calls", parallel)
	}
	if mode == "" && name == "" && !(to == Messages && parallel == false) {
		return nil
	}
	if mode == "" {
		mode = "auto"
	}
	switch to {
	case Messages:
		if mode == "required" {
			mode = "any"
		}
		spec := object{"type": mode}
		if name != "" {
			spec["type"] = "tool"
			spec["name"] = name
		}
		if parallel == false {
			spec["disable_parallel_tool_use"] = true
		}
		out["tool_choice"] = spec
	case Gemini:
		if mode == "required" {
			mode = "any"
		}
		cfg := object{"mode": strings.ToUpper(mode)}
		if name != "" {
			cfg["allowedFunctionNames"] = []string{name}
		}
		out["toolConfig"] = object{"functionCallingConfig": cfg}
	case Responses, Chat:
		out["tool_choice"] = mode
		if name != "" {
			if to == Responses {
				out["tool_choice"] = object{"type": "function", "name": name}
			} else {
				out["tool_choice"] = object{"type": "function", "function": object{"name": name}}
			}
		}
	}
	return nil
}
