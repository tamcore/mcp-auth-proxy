package ui

import (
	"net/url"
	"slices"
)

// FormState is a refused portal form: the page shows it again with its input
// and the error at the field. ID identifies the key or server, if any.
// Only non-secret input belongs in Values.
type FormState struct {
	Name, ID       string
	Field, Message string
	Values         url.Values
}

// Is reports whether the named form was refused.
func (f FormState) Is(name, id string) bool { return f.Name == name && f.ID == id }

// Err returns the error of one field of the named form, empty for none.
func (f FormState) Err(name, id, field string) string {
	if !f.Is(name, id) || f.Field != field {
		return ""
	}
	return f.Message
}

// Value returns the refused input of a field, or the fallback.
func (f FormState) Value(name, id, field, fallback string) string {
	if !f.Is(name, id) {
		return fallback
	}
	return f.Values.Get(field)
}

// Checked reports whether a choice was made in the refused input, or the fallback.
func (f FormState) Checked(name, id, field, choice string, fallback bool) bool {
	if !f.Is(name, id) {
		return fallback
	}
	return slices.Contains(f.Values[field], choice)
}
