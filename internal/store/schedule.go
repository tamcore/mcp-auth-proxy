package store

import (
	_ "embed"
	"errors"
	"strings"
	"time"
	_ "time/tzdata" // the minimal container may have no zoneinfo
	"unicode/utf8"
)

// Schedule is an owner's reusable window for skipping a code. Start is a local
// calendar time in Zone. Minutes is elapsed time, including on clock changes.
type Schedule struct {
	ID, UserID, Name    string
	Start, Zone, Repeat string
	Minutes             int
	ReadOnly            bool
	Revision            int64
}

const scheduleLayout = "2006-01-02T15:04"

func (s Schedule) Validate() error {
	_, _, err := s.calendar()
	return err
}

// Use the names and aliases shipped with Go's tzdata. LoadLocation alone
// also accepts files and custom aliases specific to the host. Refresh this
// list with go generate ./internal/store when updating the Go toolchain.
//
//go:generate sh -c "unzip -Z1 '$GOROOT/lib/time/zoneinfo.zip' > schedule_zones.txt"
//go:embed schedule_zones.txt
var scheduleZones string

func scheduleZoneName(name string) bool {
	// Factory is the tzdb placeholder for an unconfigured zone.
	if name == "" || name == "Factory" || len(name) > 100 {
		return false
	}
	for line := range strings.Lines(scheduleZones) {
		if strings.TrimSuffix(line, "\n") == name {
			return true
		}
	}
	return false
}

// calendar represents wall times in UTC for date arithmetic only.
func (s Schedule) calendar() (time.Time, *time.Location, error) {
	var zero time.Time
	if strings.TrimSpace(s.Name) == "" || utf8.RuneCountInString(s.Name) > 80 {
		return zero, nil, errors.New("enter a schedule name of up to 80 characters")
	}
	if s.Minutes < 1 || s.Minutes > 1440 {
		return zero, nil, errors.New("enter a duration of 1 to 1440 minutes")
	}
	switch s.Repeat {
	case "once", "daily", "weekly", "yearly":
	default:
		return zero, nil, errors.New("choose how often the schedule repeats")
	}
	if !scheduleZoneName(s.Zone) {
		return zero, nil, errors.New("enter a time zone such as Europe/Berlin or UTC")
	}
	loc, err := time.LoadLocation(s.Zone)
	if err != nil {
		return zero, nil, errors.New("unknown time zone, use a name such as Europe/Berlin or UTC")
	}
	first, err := time.Parse(scheduleLayout, s.Start)
	if err != nil || first.Year() < 1 || first.Format(scheduleLayout) != s.Start {
		return zero, nil, errors.New("enter a start date and time")
	}
	if _, ok := wallInstant(first, loc); !ok {
		return zero, nil, errors.New("the start time does not exist in this time zone")
	}
	return first, loc, nil
}

// wallInstant skips nonexistent times and uses the first occurrence of a
// repeated time. time.Date alone can choose either side of a transition.
func wallInstant(wall time.Time, loc *time.Location) (time.Time, bool) {
	y, m, d := wall.Date()
	at := time.Date(y, m, d, wall.Hour(), wall.Minute(), 0, 0, loc)
	_, offset := at.Zone()
	if !at.Add(time.Duration(offset) * time.Second).Equal(wall) {
		return time.Time{}, false
	}
	if start, _ := at.ZoneBounds(); !start.IsZero() {
		_, before := start.Add(-time.Second).Zone()
		if before > offset {
			earlier := at.Add(time.Duration(offset-before) * time.Second)
			if _, actual := earlier.Zone(); actual == before {
				return earlier, true
			}
		}
	}
	return at, true
}

// Active includes the start but excludes the end. Use the calendar date for
// recurrence so a daily noon window stays at noon across daylight saving.
func (s Schedule) Active(now time.Time) bool {
	first, loc, err := s.calendar()
	if err != nil {
		return false
	}
	y, m, d := now.In(loc).Date()
	today := time.Date(y, m, d, first.Hour(), first.Minute(), 0, 0, time.UTC)
	// A window lasts at most 24 hours. A forward jump can cross a second midnight.
	for i := 0; i <= 2; i++ {
		day := today.AddDate(0, 0, -i)
		if day.Before(first) {
			break
		}
		if !s.occurs(first, day) {
			continue
		}
		start, ok := wallInstant(day, loc)
		if ok && !now.Before(start) && now.Before(start.Add(time.Duration(s.Minutes)*time.Minute)) {
			return true
		}
	}
	return false
}

func (s Schedule) occurs(first, day time.Time) bool {
	switch s.Repeat {
	case "daily":
		return true
	case "weekly":
		return first.Weekday() == day.Weekday()
	case "yearly":
		return first.Month() == day.Month() && first.Day() == day.Day()
	default:
		return first.Equal(day)
	}
}
