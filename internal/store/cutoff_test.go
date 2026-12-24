package store

import (
	"errors"
	"testing"
	"time"
)

// TestEveryChangeMovesTheCutoff makes each change in the same second.
func TestEveryChangeMovesTheCutoff(t *testing.T) {
	now := time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)
	st, next := seedDisable(t, now), now.Add(time.Second)
	invite, err := st.CreateInvite(t.Context(), offUser, now)
	if err != nil {
		t.Fatal(err)
	}
	last := now
	for i, change := range []func() error{
		func() error { return st.SetUserDisabled(t.Context(), offUser, true, now) },
		func() error { return st.SetUserDisabled(t.Context(), offUser, false, now) },
		func() error { return st.SetSessionsSince(t.Context(), offUser, next) },
		func() error { _, err := st.SetUserPassword(t.Context(), &User{ID: offUser}, "h1", next); return err },
		func() error { _, err := st.ConsumeInvite(t.Context(), invite, "h2", now, next); return err },
		func() error { return st.SetUserDisabled(t.Context(), offUser, true, now) },
		func() error { return st.SetUserDisabled(t.Context(), offUser, false, now) },
	} {
		if err := change(); err != nil {
			t.Fatalf("change %d: %v", i, err)
		}
		u, err := st.UserByID(t.Context(), offUser)
		if err != nil {
			t.Fatal(err)
		}
		if u.SessionsSince == nil || !u.SessionsSince.After(last) || u.SessionsSince.Nanosecond() != 0 {
			t.Fatalf("change %d: cutoff %v after %v", i, u.SessionsSince, last)
		}
		last = *u.SessionsSince
	}
	if err := st.SetUserDisabled(t.Context(), offUser, false, now); err != nil {
		t.Fatal(err)
	}
	u, err := st.UserByID(t.Context(), offUser)
	if err != nil || !u.SessionsSince.Equal(last) {
		t.Errorf("a repeated Enable moved the cutoff: %+v, %v", u, err)
	}
	stay, err := st.UserByID(t.Context(), stayUser)
	if err != nil || stay.SessionsSince != nil {
		t.Errorf("another user was affected: %+v, %v", stay, err)
	}
}

func TestCutoffFollowsTheClock(t *testing.T) {
	st, later := seedDisable(t, nowUTC()), nowUTC().Add(time.Hour)
	cutoff, err := st.SetUserPassword(t.Context(), &User{ID: offUser}, "h3", later)
	if err != nil || !cutoff.Equal(later) {
		t.Errorf("the cutoff does not follow the clock: %v, %v", cutoff, err)
	}
	if err := st.SetSessionsSince(t.Context(), "u_none", later); !errors.Is(err, ErrNotFound) {
		t.Errorf("an unknown user: %v", err)
	}
}
