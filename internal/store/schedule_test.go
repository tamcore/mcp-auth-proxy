package store

import (
	"testing"
	"time"
)

const (
	testOnce   = "once"
	berlin     = "Europe/Berlin"
	testDaily  = "daily"
	testYearly = "yearly"
	yearEnd    = "2026-12-31T22:00"
	noonStart  = "2026-01-01T12:00"
	nightStart = "2026-01-01T02:15"
)

func TestScheduleWindows(t *testing.T) {
	for _, c := range []struct {
		repeat, start, instant string
		active                 bool
	}{
		{testOnce, yearEnd, "2026-12-31T20:59:59Z", false},
		{testOnce, yearEnd, "2026-12-31T21:00:00Z", true},
		{testOnce, yearEnd, "2026-12-31T21:30:00Z", false},
		{testOnce, yearEnd, "2027-12-31T21:00:00Z", false},
		{testYearly, yearEnd, "2027-12-31T21:10:00Z", true},
		{testYearly, "2024-02-29T12:00", "2025-03-01T11:00:00Z", false},
		{testYearly, "2024-02-29T12:00", "2028-02-29T11:00:00Z", true},
		{"weekly", "2026-12-31T23:50", "2027-01-07T23:10:00Z", true},
		{"weekly", "2026-12-31T23:50", "2027-01-08T23:10:00Z", false},
		{testDaily, noonStart, "2025-12-31T11:10:00Z", false},
		{testDaily, noonStart, "2026-06-01T10:00:00Z", true},
		{testDaily, nightStart, "2026-03-29T01:15:00Z", false},
		{testDaily, nightStart, "2026-10-25T00:15:00Z", true},
		{testDaily, nightStart, "2026-10-25T01:15:00Z", false},
	} {
		s := Schedule{Name: "Test", Start: c.start, Zone: berlin, Repeat: c.repeat, Minutes: 30}
		now, err := time.Parse(time.RFC3339, c.instant)
		if err != nil {
			t.Fatal(err)
		}
		if got := s.Active(now); got != c.active {
			t.Errorf("%v at %s: %v", s, c.instant, got)
		}
	}
}

func TestScheduleRejectsInvalidWindows(t *testing.T) {
	good := Schedule{Name: "Test", Start: noonStart, Zone: berlin, Repeat: testDaily, Minutes: 30}
	for _, change := range []func(*Schedule){
		func(s *Schedule) { s.Start = "2026-03-29T02:15" },
		func(s *Schedule) { s.Start = "2026-02-30T00:00" },
		func(s *Schedule) { s.Minutes = 0 },
		func(s *Schedule) { s.Minutes = 1441 },
		func(s *Schedule) { s.Zone = "Local" },
		func(s *Schedule) { s.Zone = "" },
		func(s *Schedule) { s.Zone = "Not/AZone" },
		func(s *Schedule) { s.Name = "" },
		func(s *Schedule) { s.Repeat = "hourly" },
	} {
		s := good
		change(&s)
		if s.Validate() == nil || s.Active(time.Date(2026, 1, 1, 11, 0, 0, 0, time.UTC)) {
			t.Errorf("accepted %+v", s)
		}
	}
}

func TestScheduleNamedZones(t *testing.T) {
	s := Schedule{Name: "All day", Start: noonStart, Repeat: testDaily, Minutes: 1440}
	now := time.Date(2026, 1, 5, 12, 0, 0, 0, time.UTC)
	for _, zone := range []string{"UTC", berlin, "America/Argentina/Buenos_Aires", "Etc/GMT+5", "US/Eastern", "Japan"} {
		s.Zone = zone
		if err := s.Validate(); err != nil || !s.Active(now) {
			t.Errorf("rejected zone %q: %v", zone, err)
		}
	}
	for _, zone := range []string{
		"Local", "localtime", "./localtime", "LOCALTIME", "posixrules", "Factory",
		"posix/Europe/Berlin", "right/UTC", "SystemV/EST5EDT", "Site/Office", "UTC\nUniversal",
		"/etc/localtime", "./UTC", "Europe/./Berlin", "Europe//Berlin", "Europe/../UTC", "Europe/Berlin/",
		`Europe\Berlin`, "Europe/Berlin\x00",
	} {
		// Many hosts have no such files. The name itself must be rejected.
		if scheduleZoneName(zone) {
			t.Errorf("passed %q to the time zone loader", zone)
		}
		s.Zone = zone
		if s.Validate() == nil {
			t.Errorf("accepted zone %q", zone)
		}
		if s.Active(now) {
			t.Errorf("active with invalid stored zone %q", zone)
		}
	}
}
