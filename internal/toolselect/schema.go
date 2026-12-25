package toolselect

import (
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
// understand is no text field.
func ReadSchema(schema any) Schema {
	raw, err := json.Marshal(schema)
	if err != nil {
		return Schema{}
	}
	var top struct {
		Properties map[string]json.RawMessage `json:"properties"`
		Required   []string                   `json:"required"`
	}
	if json.Unmarshal(raw, &top) != nil {
		return Schema{}
	}
	out := Schema{fields: map[string]property{}, required: top.Required}
	for name, raw := range top.Properties {
		out.fields[name] = readProperty(raw)
	}
	return out
}

func readProperty(raw json.RawMessage) property {
	var p struct {
		Type  json.RawMessage   `json:"type"`
		Enum  []json.RawMessage `json:"enum"`
		Const json.RawMessage   `json:"const"`
		AnyOf []json.RawMessage `json:"anyOf"`
		OneOf []json.RawMessage `json:"oneOf"`
		AllOf json.RawMessage   `json:"allOf"`
		Not   json.RawMessage   `json:"not"`
		Ref   json.RawMessage   `json:"$ref"`
	}
	if json.Unmarshal(raw, &p) != nil || p.AllOf != nil || p.Not != nil || p.Ref != nil {
		return property{}
	}
	if choices := append(p.AnyOf, p.OneOf...); len(choices) > 0 {
		if p.Type != nil || p.Enum != nil || p.Const != nil || p.AnyOf != nil && p.OneOf != nil {
			return property{}
		}
		return oneText(choices)
	}
	if p.Const != nil {
		p.Enum = append(p.Enum, p.Const)
	}
	return property{isText: isTextType(p.Type), enum: texts(p.Enum)}
}

// texts returns the strings in an enum, not nil if there is an enum.
func texts(values []json.RawMessage) []string {
	if values == nil {
		return nil
	}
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
		var t struct {
			Type string `json:"type"`
		}
		if json.Unmarshal(raw, &t) == nil && t.Type == "null" {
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
