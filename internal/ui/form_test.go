package ui

import (
	"net/url"
	"strings"
	"testing"
)

func TestFormStateBelongsToOneForm(t *testing.T) {
	const field = "ttl"
	f := FormState{Name: field, ID: "key_a", Field: field, Message: "too short",
		Values: url.Values{field: {"30s"}, "upstream": {"echo"}}}
	if f.Err(field, "key_a", field) != "too short" || f.Value(field, "key_a", field, "8h") != "30s" ||
		!f.Checked(field, "key_a", "upstream", "echo", false) || f.Checked(field, "key_a", "upstream", "other", true) {
		t.Error("the refused form lost its input or its error")
	}
	for _, other := range [][2]string{{field, "key_b"}, {"networks", "key_a"}} {
		if f.Is(other[0], other[1]) || f.Err(other[0], other[1], field) != "" ||
			f.Value(other[0], other[1], field, "8h") != "8h" || !f.Checked(other[0], other[1], "upstream", "other", true) {
			t.Errorf("form %v shows the input of another form", other)
		}
	}
	if f.Err(field, "key_a", "label") != "" {
		t.Error("the error appears at another field")
	}
}

func TestDeleteNoteNamesTheRealEffect(t *testing.T) {
	for want, s := range map[string]Server{
		"nothing changes for your keys":      {Unusable: true},
		"No key uses it.":                    {},
		"Keys that use it: tablet #1.":       {UsedBy: "tablet #1"},
		"They then use the global server of": {UsedBy: "tablet #1", Replaces: "global"},
	} {
		if got := deleteNote(s); !strings.Contains(got, want) {
			t.Errorf("%+v: %q does not say %q", s, got, want)
		}
	}
}
