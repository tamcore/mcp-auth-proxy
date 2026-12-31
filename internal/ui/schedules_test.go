package ui

import (
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestScheduleSummaryShowsLocalTimeAndScope(t *testing.T) {
	s := store.Schedule{Start: "2026-12-31T22:00", Zone: "Europe/Berlin", Minutes: 30}
	const from = " · from 31 Dec 2026"
	const zone = " Europe/Berlin · 30 min"
	for repeat, want := range map[string]string{
		"once":   "Once on 31 Dec 2026 at 22:00" + zone,
		"daily":  "Daily at 22:00" + zone + from,
		"weekly": "Weekly on Thursday at 22:00" + zone + from,
		"yearly": "Yearly on 31 Dec at 22:00" + zone + from,
	} {
		s.Repeat = repeat
		s.ReadOnly = false
		if got := ScheduleSummary(&s); got != want {
			t.Errorf("%s: got %q, want %q", repeat, got, want)
		}
		s.ReadOnly = true
		if got := ScheduleSummary(&s); got != want+" · Read-only" {
			t.Errorf("%s: missing restriction in %q", repeat, got)
		}
	}
	for _, bad := range []store.Schedule{{}, {Start: s.Start, Repeat: "unknown"}} {
		if got := ScheduleSummary(&bad); got != "Invalid schedule" {
			t.Errorf("bad schedule shown as %q", got)
		}
	}
}
