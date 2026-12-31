package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
)

// Gemini function declarations accept a subset of JSON Schema. Bound both
// depth and total expanded nodes, since a local reference can fan out.
type schemaConverter struct {
	root      object
	remaining int
}

func geminiSchema(value any) (object, error) {
	c := schemaConverter{root: obj(value), remaining: 4096}
	out, err := c.convert(value, 0, nil)
	if err == nil && out == nil {
		out = object{"type": "object"}
	}
	return out, err
}

func (c *schemaConverter) spend(depth int) error {
	c.remaining--
	if depth > 32 || c.remaining < 0 {
		return errors.New("Gemini schema expansion limit exceeded")
	}
	return nil
}

func (c *schemaConverter) flatten(value any, depth int, stack []string) (object, []string, error) {
	if err := c.spend(depth); err != nil {
		return nil, nil, err
	}
	if value == true {
		return object{}, stack, nil
	}
	schema := obj(value)
	if schema == nil {
		return nil, stack, nil
	}
	base := maps.Clone(schema)
	delete(base, "$ref")
	delete(base, "allOf")
	if ref := str(schema["$ref"]); ref != "" {
		path := strings.Split(ref, "/")
		if len(path) != 3 || path[0] != "#" || (path[1] != "$defs" && path[1] != "definitions") || slices.Contains(stack, ref) {
			return nil, nil, unsupported("$ref")
		}
		name := strings.ReplaceAll(strings.ReplaceAll(path[2], "~1", "/"), "~0", "~")
		target, ok := obj(c.root[path[1]])[name]
		if !ok {
			return nil, nil, unsupported("$ref")
		}
		resolved, refs, err := c.flatten(target, depth+1, append(stack, ref))
		if err != nil {
			return nil, nil, err
		}
		if resolved == nil {
			return nil, refs, nil
		}
		mergeSchema(resolved, base)
		base = resolved
		stack = refs
	}
	for _, branch := range list(schema["allOf"]) {
		resolved, _, err := c.flatten(branch, depth+1, stack)
		if err != nil {
			return nil, nil, err
		}
		if resolved == nil {
			return nil, nil, unsupported("allOf")
		}
		mergeSchema(base, resolved)
	}
	return base, stack, nil
}

// Keep shared definitions immutable while unioning object properties and required keys.
func mergeSchema(base, other object) {
	for key, v := range other {
		switch key {
		case "properties":
			props := object{}
			maps.Copy(props, obj(base[key]))
			for name, child := range obj(v) {
				if prev := obj(props[name]); prev != nil && obj(child) != nil {
					props[name] = object{"allOf": []any{prev, child}}
				} else {
					props[name] = child
				}
			}
			base[key] = props
		case "required":
			required := slices.Clone(list(base[key]))
			seen := map[string]bool{}
			for _, item := range required {
				seen[str(item)] = true
			}
			for _, item := range list(v) {
				if !seen[str(item)] {
					required = append(required, item)
					seen[str(item)] = true
				}
			}
			base[key] = required
		default:
			if _, ok := base[key]; !ok {
				base[key] = v
			}
		}
	}
}

func (c *schemaConverter) convert(value any, depth int, stack []string) (object, error) {
	schema, refs, err := c.flatten(value, depth, stack)
	if err != nil || schema == nil {
		return nil, err
	}
	if schema["not"] != nil {
		return nil, unsupported("not")
	}
	out := object{}
	for _, key := range []string{"format", "title", "description", "nullable", "default", "minItems", "maxItems", "required", "minProperties", "maxProperties", "minimum", "maximum", "minLength", "maxLength", "pattern", "example", "propertyOrdering"} {
		put(out, key, schema[key])
	}
	props := object{}
	for name, v := range obj(schema["properties"]) {
		child, err := c.convert(v, depth+1, refs)
		if err != nil {
			return nil, fmt.Errorf("properties.%s: %w", name, err)
		}
		if child != nil {
			props[name] = child
		}
	}
	if len(props) > 0 {
		out["properties"] = props
	}
	for _, key := range []string{"oneOf", "anyOf"} {
		if schema[key] == nil {
			continue
		}
		choices, err := c.branches(list(schema[key]), depth, refs)
		if err != nil {
			return nil, err
		}
		if len(choices) == 0 {
			return nil, unsupported(key)
		}
		out["anyOf"] = choices
	}
	items := slices.Clone(list(schema["prefixItems"]))
	if tuple := list(schema["items"]); tuple != nil {
		items = append(items, tuple...)
	} else if schema["items"] != nil && (schema["items"] != true || len(items) == 0) {
		items = append(items, schema["items"])
	}
	elements, err := c.branches(items, depth, refs)
	if err != nil {
		return nil, err
	}
	if len(elements) == 1 {
		out["items"] = elements[0]
	} else if len(elements) > 1 {
		out["items"] = object{"anyOf": elements}
	}
	if kind := str(schema["type"]); kind != "" {
		out["type"] = kind
	}
	var types []string
	for _, v := range list(schema["type"]) {
		if v == "null" {
			out["nullable"] = true
		} else if str(v) != "" && !slices.Contains(types, str(v)) {
			types = append(types, str(v))
		}
	}
	if len(types) == 1 {
		out["type"] = types[0]
	} else if len(types) > 1 && out["anyOf"] == nil {
		choices := make([]object, 0, len(types))
		for _, kind := range types {
			choices = append(choices, object{"type": kind})
		}
		out["anyOf"] = choices
	}
	values := list(schema["enum"])
	if len(values) == 0 && schema["const"] != nil {
		values = []any{schema["const"]}
	}
	if len(values) > 0 && !slices.ContainsFunc(values, func(v any) bool { _, ok := v.(string); return !ok }) {
		out["enum"] = values
	}
	if out["type"] == nil && out["anyOf"] == nil {
		kind := inferType(schema, values, depth == 0)
		if kind == "" {
			return nil, unsupported("type")
		}
		out["type"] = kind
	}
	return out, nil
}
func (c *schemaConverter) branches(values []any, depth int, refs []string) ([]object, error) {
	var result []object
	for _, v := range values {
		branch, err := c.convert(v, depth+1, refs)
		if err != nil {
			return nil, err
		}
		if branch != nil {
			result = append(result, branch)
		}
	}
	return result, nil
}
func hasAnyKey(schema object, keys ...string) bool {
	for _, key := range keys {
		if _, ok := schema[key]; ok {
			return true
		}
	}
	return false
}
func inferType(schema object, values []any, root bool) string {
	if hasAnyKey(schema, "properties", "required", "additionalProperties", "patternProperties", "minProperties", "maxProperties") {
		return "object"
	}
	if hasAnyKey(schema, "items", "prefixItems", "minItems", "maxItems", "uniqueItems", "contains") {
		return "array"
	}
	var kind string
	for _, v := range values {
		if v == nil {
			continue
		}
		next := valueType(v)
		if kind == "" || kind == next {
			kind = next
			continue
		}
		if (kind == "integer" && next == "number") || (kind == "number" && next == "integer") {
			kind = "number"
			continue
		}
		return ""
	}
	if kind != "" {
		return kind
	}
	if hasAnyKey(schema, "minLength", "maxLength", "pattern", "format") {
		return "string"
	}
	if hasAnyKey(schema, "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf") {
		return "number"
	}
	if root {
		return "object"
	}
	return valueType(schema["default"])
}
func valueType(v any) string {
	switch val := v.(type) {
	case object:
		return "object"
	case []any:
		return "array"
	case bool:
		return "boolean"
	case json.Number:
		if strings.ContainsAny(string(val), ".eE") {
			return "number"
		}
		return "integer"
	default:
		return "string"
	}
}
