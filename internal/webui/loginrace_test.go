package webui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// duringPasswordCheck sends a form and runs change while its password check is
// under way: after the user was read, and before the answer.
func duringPasswordCheck(t *testing.T, ui *WebUI, handler http.HandlerFunc, form url.Values,
	cookie *http.Cookie, change func()) *http.Response {
	t.Helper()
	slot := make(chan struct{}) // unbuffered: the check starts and ends with the test
	ui.passwordChecks = slot
	req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if cookie != nil {
		req.AddCookie(cookie)
	}
	rec := httptest.NewRecorder()
	done := make(chan struct{})
	go func() {
		defer close(done)
		handler(rec, req)
	}()
	<-slot
	change()
	slot <- struct{}{}
	select {
	case <-done:
	case <-slot: // the hash of a new password
		slot <- struct{}{}
		<-done
	}
	ui.passwordChecks = make(chan struct{}, maxPasswordChecks)
	return rec.Result()
}

// changePassword sets newPw.
func changePassword(t *testing.T, st *store.Store, userID string) {
	t.Helper()
	user, err := st.UserByID(t.Context(), userID)
	if err != nil {
		t.Fatal(err)
	}
	hash, err := store.HashPassword(newPw)
	if err != nil {
		t.Fatal(err)
	}
	// A cutoff in the past: the login must not depend on the clock.
	if _, err := st.SetUserPassword(t.Context(), user, hash, time.Now().UTC().Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
}

func TestLoginDuringAnAccountChange(t *testing.T) {
	const old = "old-password"
	for name, tc := range map[string]struct {
		change func(*testing.T, *store.Store)
		want   int
	}{
		"own password": {func(t *testing.T, st *store.Store) {
			t.Helper()
			changePassword(t, st, "u_"+testAlice)
		}, http.StatusUnauthorized},
		"own logout": {func(t *testing.T, st *store.Store) {
			t.Helper()
			if err := st.SetSessionsSince(t.Context(), "u_"+testAlice, time.Now().UTC().Add(-time.Hour)); err != nil {
				t.Fatal(err)
			}
		}, http.StatusUnauthorized},
		"password of another user": {func(t *testing.T, st *store.Store) {
			t.Helper()
			changePassword(t, st, "u_"+testBob)
		}, http.StatusFound},
		"nothing": {func(*testing.T, *store.Store) {}, http.StatusFound},
	} {
		t.Run(name, func(t *testing.T) {
			st, ts, _, ui := newTestWebUI(t)
			seedUser(t, st, testAlice, old)
			seedUser(t, st, testBob, old)
			form := url.Values{userField: {testAlice}, pwField: {old}}
			resp := duringPasswordCheck(t, ui, ui.handleLogin, form, nil, func() { tc.change(t, st) })
			_ = resp.Body.Close()
			cookie := sessionCookie(resp)
			if resp.StatusCode != tc.want || (cookie != nil) != (tc.want == http.StatusFound) {
				t.Fatalf("status %d, cookie %v; want %d", resp.StatusCode, cookie != nil, tc.want)
			}
			if cookie == nil {
				if len(resp.Cookies()) != 0 {
					t.Errorf("a refused login sets %v", resp.Cookies())
				}
				return
			}
			if code, _ := settingsBody(t, ts, cookie); code != http.StatusOK {
				t.Fatalf("the new login does not work: %d", code)
			}
		})
	}
}

func TestSessionIsBoundToThePasswordThatWasChecked(t *testing.T) {
	st, ts, _, ui := newTestWebUI(t)
	before := seedUser(t, st, testAlice, "old-password")
	changePassword(t, st, before.ID)
	// Issued after the change, for the user as read before it.
	stale := &http.Cookie{Name: SessionCookie, Value: ui.sessions.IssueFor(before)}
	if code, _ := settingsBody(t, ts, stale); code != http.StatusFound {
		t.Fatalf("a login with the old password is valid after the change: %d", code)
	}
	if code, _ := settingsBody(t, ts, login(t, ts, testAlice, newPw)); code != http.StatusOK {
		t.Fatalf("a login with the new password: %d", code)
	}
}

func TestPasswordChangeCannotReplaceANewerPassword(t *testing.T) {
	const old = "old-password"
	st, ts, _, ui := newTestWebUI(t)
	user := seedUser(t, st, testAlice, old)
	cookie := login(t, ts, testAlice, old)
	form := url.Values{currentField: {old}, pwField: {"late-password"}, pw2Field: {"late-password"}}
	resp := duringPasswordCheck(t, ui, ui.handlePasswordChange, form, cookie, func() {
		changePassword(t, st, user.ID)
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest || sessionCookie(resp) != nil {
		t.Fatalf("status %d, cookie %v; want 400 and no login", resp.StatusCode, sessionCookie(resp))
	}
	login(t, ts, testAlice, newPw)
}
