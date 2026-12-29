package ui

import (
	"fmt"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

type ScheduleRow struct {
	*store.Schedule
	Value, Summary string
	Active         bool
	Links          []RuleLink
}

type RuleLink struct{ ID, Name string }

type ScheduleEditor struct {
	ScheduleRow
	Error string
}

// ScheduleSummary also describes grants on the OAuth consent page.
func ScheduleSummary(s *store.Schedule) string {
	start, err := time.Parse("2006-01-02T15:04", s.Start)
	if err != nil {
		return "Invalid schedule"
	}
	var when string
	switch s.Repeat {
	case "once":
		when = start.Format("Once on 2 Jan 2006 at 15:04")
	case "daily":
		when = start.Format("Daily at 15:04")
	case "weekly":
		when = start.Format("Weekly on Monday at 15:04")
	case "yearly":
		when = start.Format("Yearly on 2 Jan at 15:04")
	default:
		return "Invalid schedule"
	}
	text := fmt.Sprintf("%s %s · %d min", when, s.Zone, s.Minutes)
	if s.Repeat != "once" {
		text += start.Format(" · from 2 Jan 2006")
	}
	if s.ReadOnly {
		text += " · Read-only"
	}
	return text
}

// ConsentWindow describes a timed rule applicable to a new OAuth client.
type ConsentWindow struct {
	Summary         string
	Tools, Patterns []string
}
