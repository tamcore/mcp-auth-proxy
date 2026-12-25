package cmd

import "testing"

func TestBrowserCommandOfTheSystem(t *testing.T) {
	for goos, want := range map[string]string{"darwin": "open", "linux": "xdg-open"} {
		if got := browserCommand(goos); got != want {
			t.Errorf("%s: %s, want %s", goos, got, want)
		}
	}
}
