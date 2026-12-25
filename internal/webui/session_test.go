package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestSessionRejectedAfterCutoffOrDisable(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	if err := st.CreateUser(ctx, &store.User{ID: "u_s", Username: "s", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	clock := now
	s := NewSessions([]byte("0123456789abcdef0123456789abcdef"), func() time.Time { return clock })
	wantValid := func(want bool, cookie, what string) {
		t.Helper()
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
		if _, ok := s.User(r, st); ok != want {
			t.Fatalf("%s: valid %t, want %t", what, ok, want)
		}
	}
	issue := func() string {
		u, err := st.UserByID(ctx, "u_s")
		if err != nil {
			t.Fatal(err)
		}
		return s.IssueFor(u)
	}
	old := issue()
	wantValid(true, old, "a new session")
	clock = now.Add(time.Minute)
	if err := st.SetSessionsSince(ctx, "u_s", clock); err != nil {
		t.Fatal(err)
	}
	wantValid(false, old, "a session from before the cutoff")
	fresh := issue()
	wantValid(true, fresh, "a session issued at the cutoff")
	// A login in the same second as a password change, before the cutoff.
	if err := st.SetSessionsSince(ctx, "u_s", clock.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	fresh = issue()
	wantValid(true, fresh, "a login right after a password change")
	if err := st.SetUserDisabled(ctx, "u_s", true, clock); err != nil {
		t.Fatal(err)
	}
	wantValid(false, fresh, "a disabled user's session")
}
