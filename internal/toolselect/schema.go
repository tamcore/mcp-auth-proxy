package toolselect

import (
	"cmp"
	"encoding/json"
	"fmt"
	"slices"
)

// Schema is what conditions need of the input schema of a tool. The zero value
// has no fields, so no condition ever fits it.
type Schema struct {
	fields   map[string]property
	required []string
}

// Tool is a tool that a server offers.
type Tool struct {
	Name   string
	Schema Schema
}

type property struct {
	isText bool     // a string, or a string or null
	enum   []string // the only values, nil for any
}

// ReadSchema reads an input schema as a server sent it. What it does not
// understand is no text field. Keywords count only in their exact spelling, which
// a struct would not ensure.
func ReadSchema(schema any) Schema {
	raw, err := json.Marshal(schema)
	if err != nil {
		return Schema{}
	}
	var top, properties map[string]json.RawMessage
	if json.Unmarshal(raw, &top) != nil || json.Unmarshal(top["properties"], &properties) != nil {
		return Schema{}
	}
	out := Schema{fields: map[string]property{}}
	if required, ok := top["required"]; ok && json.Unmarshal(required, &out.required) != nil {
		return Schema{}
	}
	for name, raw := range properties {
		out.fields[name] = readProperty(raw)
	}
	return out
}

func readProperty(raw json.RawMessage) property {
	var p map[string]json.RawMessage
	if json.Unmarshal(raw, &p) != nil {
		return property{}
	}
	has := func(keyword string) bool { _, ok := p[keyword]; return ok }
	if slices.ContainsFunc([]string{"allOf", "not", "if", "$ref", "$dynamicRef"}, has) {
		return property{}
	}
	if has("anyOf") || has("oneOf") {
		if has("type") || has("enum") || has("const") || has("anyOf") && has("oneOf") {
			return property{}
		}
		var choices []json.RawMessage
		if json.Unmarshal([]byte(cmp.Or(string(p["anyOf"]), string(p["oneOf"]))), &choices) != nil {
			return property{}
		}
		return oneText(choices)
	}
	if !isTextType(p["type"]) {
		return property{}
	}
	return allowedText(p)
}

// allowedText returns a text field with the values that enum and const both
// allow.
func allowedText(p map[string]json.RawMessage) property {
	out := property{isText: true}
	if raw, ok := p["enum"]; ok {
		var values []json.RawMessage
		if json.Unmarshal(raw, &values) != nil {
			return property{}
		}
		out.enum = texts(values)
	}
	if raw, ok := p["const"]; ok {
		only := texts([]json.RawMessage{raw})
		if out.enum != nil {
			only = slices.DeleteFunc(only, func(s string) bool { return !slices.Contains(out.enum, s) })
		}
		out.enum = only
	}
	return out
}

// texts returns the strings in an enum, never nil.
func texts(values []json.RawMessage) []string {
	out := []string{}
	for _, raw := range values {
		var s *string
		if json.Unmarshal(raw, &s) == nil && s != nil {
			out = append(out, *s)
		}
	}
	return out
}

// oneText reads "a string or null", which some servers write as a choice.
func oneText(choices []json.RawMessage) property {
	var text *property
	for _, raw := range choices {
		var t map[string]json.RawMessage
		if json.Unmarshal(raw, &t) == nil && string(t["type"]) == `"null"` {
			continue
		}
		p := readProperty(raw)
		if !p.isText || text != nil {
			return property{}
		}
		text = &p
	}
	if text == nil {
		return property{}
	}
	return *text
}

func isTextType(raw json.RawMessage) bool {
	var one string
	if json.Unmarshal(raw, &one) == nil {
		return one == "string"
	}
	var many []string
	if json.Unmarshal(raw, &many) != nil || !slices.Contains(many, "string") {
		return false
	}
	return !slices.ContainsFunc(many, func(t string) bool { return t != "string" && t != "null" })
}

// TextFields returns the names of the fields that conditions can use, and which
// of them every call must have.
func (s Schema) TextFields() (all, required []string) {
	for name, p := range s.fields {
		if !p.isText {
			continue
		}
		all = append(all, name)
		if slices.Contains(s.required, name) {
			required = append(required, name)
		}
	}
	slices.Sort(all)
	slices.Sort(required)
	return all, required
}

// Others returns the names of all fields that c does not compare.
func (c Conditions) Others(s Schema) []string {
	var out []string
	for name := range s.fields {
		if !slices.ContainsFunc(c, func(cond Condition) bool { return cond.Field == name }) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

// Fits reports whether the conditions can hold for calls of a tool with this
// schema. problem says why not. optional names the fields that a call can leave
// out; it then does not match.
func (c Conditions) Fits(s Schema) (optional []string, problem string) {
	for _, cond := range c {
		p, ok := s.fields[cond.Field]
		switch {
		case !ok:
			return nil, "it has no field " + cond.Field
		case !p.isText:
			return nil, cond.Field + " is not a text field"
		case p.enum != nil && !slices.ContainsFunc(p.enum, cond.holds):
			return nil, fmt.Sprintf("%s never has this value", cond.Field)
		}
		if !slices.Contains(s.required, cond.Field) {
			optional = append(optional, cond.Field)
		}
	}
	return optional, ""
}
