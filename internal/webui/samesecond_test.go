package webui

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// TestNoLoginSurvivesChangesInOneSecond disables and enables a user several
// times while the clock stands still, with a login after each step.
func TestNoLoginSurvivesChangesInOneSecond(t *testing.T) {
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now := time.Date(2026, 1, 1, 12, 0, 0, 500, time.UTC)
	sessions := NewSessions([]byte("0123456789abcdef0123456789abcdef"), func() time.Time { return now })
	login := func(name string) string {
		t.Helper()
		user, err := st.UserByName(t.Context(), name)
		if err != nil {
			t.Fatal(err)
		}
		return sessions.IssueFor(user)
	}
	valid := func(cookie string) bool {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/", nil)
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
		_, ok := sessions.User(r, st)
		return ok
	}
	for _, name := range []string{testAlice, testBob} {
		if err := st.CreateUser(t.Context(), &store.User{ID: name, Username: name, CreatedAt: now}); err != nil {
			t.Fatal(err)
		}
	}
	other, issued := login(testAlice), make([]string, 0, 9)
	issued = append(issued, login(testBob))
	for round := range 4 {
		for _, disabled := range []bool{true, false} {
			if err := st.SetUserDisabled(t.Context(), testBob, disabled, now); err != nil {
				t.Fatal(err)
			}
			for i, cookie := range issued {
				if valid(cookie) {
					t.Errorf("round %d, disabled=%t: login %d from before is valid", round, disabled, i)
				}
			}
			fresh := login(testBob)
			if valid(fresh) == disabled {
				t.Errorf("round %d, disabled=%t: a new login is valid: %t", round, disabled, !disabled)
			}
			issued = append(issued, fresh)
		}
	}
	if !valid(other) {
		t.Error("the login of another user ended")
	}
}
