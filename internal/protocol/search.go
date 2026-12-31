package protocol

import (
	"encoding/json"
	"slices"
	"strings"
)

// SearchRequest replaces hosted search tools with one ordinary function so the
// regular Responses-to-Chat converter can still validate the rest of the input.
func SearchRequest(body []byte) (request []byte, name string, domains []string, err error) {
	in, err := decode(body)
	if err != nil {
		return nil, "", nil, err
	}
	var retained []any
	used := map[string]bool{}
	var search object
	for _, raw := range responseTools(in) {
		tool := obj(raw)
		if strings.HasPrefix(str(tool["type"]), "web_search") {
			if search == nil {
				search = tool
			}
			continue
		}
		if tool["type"] == "namespace" {
			for _, nested := range list(tool["tools"]) {
				if strings.HasPrefix(str(obj(nested)["type"]), "web_search") {
					if search == nil {
						search = obj(nested)
					}
				} else {
					retained = append(retained, nested)
					used[str(obj(nested)["name"])] = true
				}
			}
			continue
		}
		retained = append(retained, raw)
		used[str(tool["name"])] = true
	}
	if search == nil {
		return nil, "", nil, nil
	}
	for _, v := range list(obj(search["filters"])["allowed_domains"]) {
		if domain := strings.TrimSpace(str(v)); domain != "" && !slices.Contains(domains, domain) {
			domains = append(domains, domain)
		}
	}
	name = "web_search"
	for used[name] {
		name += "_"
	}
	in["tools"] = append(retained, object{
		"type": "function", "name": name, "description": "Search for current information and cite the returned URLs.",
		"parameters": object{"type": "object", "properties": object{"query": object{"type": "string"}}, "required": []string{"query"}},
	})
	if input := list(in["input"]); input != nil {
		in["input"] = slices.DeleteFunc(input, func(item any) bool {
			kind := obj(item)["type"]
			return kind == "additional_tools" || kind == "web_search_call"
		})
	}
	if choice := in["tool_choice"]; choice == nil || strings.HasPrefix(str(obj(choice)["type"]), "web_search") {
		in["tool_choice"] = object{"type": "function", "name": name}
	}
	if include := list(in["include"]); include != nil {
		in["include"] = slices.DeleteFunc(include, func(v any) bool { return v == "web_search_call.action.sources" })
	}
	in["stream"] = false
	request, err = json.Marshal(in)
	return request, name, domains, err
}
