package ntfy

import "testing"

func TestSameServer(t *testing.T) {
	const saved = "https://ntfy.example/base"
	for raw, want := range map[string]bool{
		saved:                             true,
		"https://ntfy.example/base/":      true,
		" HTTPS://NTFY.Example:443/base ": true,
		"https://ntfy.example/BASE":       false,
		"https://ntfy.example":            false,
		"https://ntfy.example:8443/base":  false,
		"https://other.example/base":      false,
		"https://ntfy.example.evil/base":  false,
		"http://ntfy.example/base":        false,
		"https://user@ntfy.example/base":  false,
		"":                                false,
	} {
		if got := SameServer(raw, saved); got != want {
			t.Errorf("SameServer(%q, saved) = %v, want %v", raw, got, want)
		}
	}
	if !SameServer("http://localhost:80", "http://LOCALHOST/") {
		t.Error("the default http port must not matter")
	}
}
