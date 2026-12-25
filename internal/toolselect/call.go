package toolselect

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strings"
	"unicode/utf8"
)

// Call is a tool call that conditions are checked against: the arguments as the
// client sent them, and the input schema of the tool that it sees.
type Call struct {
	Arguments json.RawMessage
	Schema    any
}

// Hold reports whether all conditions hold for the arguments of a call to a tool
// with this schema. If not, why says so without the value that the client sent.
// Without conditions it is false: this is never the way to an unconditional match.
func (c Conditions) Hold(raw json.RawMessage, schema Schema) (ok bool, why string) {
	if len(c) == 0 {
		return false, "there are no conditions"
	}
	if _, problem := c.Fits(schema); problem != "" {
		return false, problem
	}
	args, err := readArguments(raw)
	if err != nil {
		return false, err.Error()
	}
	for _, cond := range c {
		value, problem := args.text(cond.Field)
		if problem != "" {
			return false, problem
		}
		if enum := schema.fields[cond.Field].enum; enum != nil && !slices.Contains(enum, value) {
			return false, cond.Field + " has a value that the tool does not allow"
		}
		if !cond.holds(value) {
			return false, cond.Field + " does not match"
		}
	}
	return true, ""
}

type arguments map[string]json.RawMessage

// readArguments reads the top level of an object. A server can take the first or
// the last of two equal names, so they make it ambiguous.
func readArguments(raw json.RawMessage) (arguments, error) {
	errObject := errors.New("the arguments are not a JSON object")
	dec := json.NewDecoder(bytes.NewReader(raw))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, errObject
	}
	out := arguments{}
	for dec.More() {
		t, err := dec.Token()
		name, ok := t.(string)
		if err != nil || !ok {
			return nil, errObject
		}
		var value json.RawMessage
		if err := dec.Decode(&value); err != nil {
			return nil, errObject
		}
		if _, twice := out[name]; twice {
			return nil, errors.New("the arguments have the same field twice")
		}
		out[name] = value
	}
	if _, err := dec.Token(); err != nil {
		return nil, errObject
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errObject
	}
	return out, nil
}

// text returns a field that the client sent as a string. Some servers ignore the
// case of names, so another spelling of the field makes it ambiguous.
func (a arguments) text(field string) (value, problem string) {
	for name := range a {
		if name != field && strings.EqualFold(name, field) {
			return "", "the arguments have " + field + " in another spelling"
		}
	}
	raw, ok := a[field]
	if !ok {
		return "", field + " is missing"
	}
	var s *string
	if json.Unmarshal(raw, &s) != nil || s == nil {
		return "", field + " is not a text"
	}
	if strings.ContainsRune(*s, utf8.RuneError) {
		return "", field + " has characters that are not valid"
	}
	return *s, ""
}
