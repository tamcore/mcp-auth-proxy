package webui

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func trustLoopback(c *config.Config) {
	c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
}

// postLogin logs in through a proxy that names client, with the given cookies.
func postLogin(t *testing.T, ts *httptest.Server, pw, client string, cookies ...*http.Cookie) *http.Response {
	t.Helper()
	form := url.Values{userField: {testAlice}, pwField: {pw}}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/login", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Forwarded-For", client)
	for _, c := range cookies {
		req.AddCookie(c)
	}
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	return resp
}

func markOf(t *testing.T, resp *http.Response) *http.Cookie {
	t.Helper()
	for _, c := range resp.Cookies() {
		if c.Name == browserCookie {
			return c
		}
	}
	t.Fatalf("status %d without the browser cookie", resp.StatusCode)
	return nil
}

func TestLockedAddressDoesNotLockTheOwner(t *testing.T) {
	st, ts := newTestUI(t, trustLoopback)
	seedUser(t, st, testAlice, "pw")
	for range maxFailedLogins {
		postLogin(t, ts, "wrong", badAddress)
	}
	if code := postLogin(t, ts, "pw", badAddress).StatusCode; code != http.StatusTooManyRequests {
		t.Fatalf("the address with the failures: %d, want 429", code)
	}
	if code := postLogin(t, ts, "pw", "203.0.113.9, "+badAddress).StatusCode; code != http.StatusTooManyRequests {
		t.Fatalf("an address that the client wrote itself was used: %d, want 429", code)
	}
	if code := postLogin(t, ts, "pw", ownerAddress).StatusCode; code != http.StatusFound {
		t.Fatalf("the owner on another address: %d, want 302", code)
	}
}

func TestClientAddressNeedsATrustedProxy(t *testing.T) {
	st, ts := newTestUI(t)
	seedUser(t, st, testAlice, "pw")
	for range maxFailedLogins {
		postLogin(t, ts, "wrong", badAddress)
	}
	if code := postLogin(t, ts, "pw", ownerAddress).StatusCode; code != http.StatusTooManyRequests {
		t.Fatalf("X-Forwarded-For of an untrusted peer was used: %d, want 429", code)
	}
}

func TestKnownBrowserLogsInWhileTheNameIsUnderAttack(t *testing.T) {
	st, ts, _, ui := newTestWebUI(t, trustLoopback)
	alice := seedUser(t, st, testAlice, "pw")
	mark := markOf(t, postLogin(t, ts, "pw", ownerAddress))
	if !mark.HttpOnly || mark.SameSite != http.SameSiteStrictMode || strings.Contains(mark.Value, testAlice) {
		t.Errorf("browser cookie: %+v", mark)
	}
	underAttack := func() {
		ui.logins.mu.Lock()
		defer ui.logins.mu.Unlock()
		ui.logins.names[testAlice] = time.Now().Add(time.Hour)
	}
	underAttack()
	forged := *mark
	forged.Value = mark.Value + "0"
	bob := loginCookie(ui.sessions, seedUser(t, st, testBob, "pw"))
	longer := *mark
	parts := strings.Split(mark.Value, ".")
	longer.Value = parts[0] + ".9" + parts[1] + "." + parts[2]
	for name, cookie := range map[string]*http.Cookie{"forged": &forged, "of another user": bob,
		"with a longer lifetime": &longer, "empty": {Name: browserCookie}} {
		if code := postLogin(t, ts, "pw", ownerAddress, cookie).StatusCode; code != http.StatusTooManyRequests {
			t.Errorf("%s mark: %d, want 429", name, code)
		}
	}
	if code := postLogin(t, ts, "wrong", ownerAddress, mark).StatusCode; code != http.StatusUnauthorized {
		t.Errorf("the mark logs in with a wrong password: %d, want 401", code)
	}
	resp := postLogin(t, ts, "pw", badAddress, mark)
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("the known browser on any address: %d, want 302", resp.StatusCode)
	}

	hash := "changed"
<<<<<<< HEAD
	if _, err := st.SetUserPassword(t.Context(), alice, hash, time.Now().UTC()); err != nil {
=======
	if _, err := st.SetUserPassword(t.Context(), alice.ID, hash, time.Now().UTC()); err != nil {
>>>>>>> 0db25c0 (test: follow the changes on master (#127) (#127))
		t.Fatal(err)
	}
	if code := postLogin(t, ts, "pw", ownerAddress, mark).StatusCode; code != http.StatusTooManyRequests {
		t.Errorf("the mark survives a password change: %d, want 429", code)
	}
}

func TestPasswordChangeKeepsTheBrowserKnown(t *testing.T) {
	st, ts, _, ui := newTestWebUI(t)
	alice := seedUser(t, st, testAlice, "pw")
	form := url.Values{currentField: {"pw"}, pwField: {newPw}, pw2Field: {newPw}}
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/settings/password", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(login(t, ts, testAlice, "pw"))
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	alice, err = st.UserByID(t.Context(), alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodPost, "/login", nil)
	r.AddCookie(markOf(t, resp))
	if _, known := ui.sessions.knownBrowser(r, alice); !known {
		t.Fatal("this browser is not known after the password change")
	}
}

// loginCookie returns the mark that a login of user sets.
func loginCookie(s *Sessions, user *store.User) *http.Cookie {
	rec := httptest.NewRecorder()
	s.logIn(rec, user, "session")
	for _, c := range rec.Result().Cookies() {
		if c.Name == browserCookie {
			return c
		}
	}
	return nil
}

func TestBrowserIsKnownForItsLifetime(t *testing.T) {
	begin := time.Date(2026, 1, 1, 12, 0, 0, 500, time.UTC)
	now := begin
	s := NewSessions([]byte("0123456789abcdef0123456789abcdef"), func() time.Time { return now })
	user := &store.User{ID: "u_1", Username: testAlice, PasswordHash: "h"}
	mark := loginCookie(s, user)
	changed, other := *user, *user
	changed.PasswordHash, other.ID = "h2", "u_2"
	knows := func(u *store.User) bool {
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/login", nil)
		r.AddCookie(mark)
		_, known := s.knownBrowser(r, u)
		return known
	}
	end := begin.Truncate(time.Second).Add(browserTTL)
	for _, tc := range []struct {
		at   time.Time
		want bool
	}{{begin, true}, {end.Add(-time.Nanosecond), true}, {end, false}, {end.Add(time.Hour), false}} {
		now = tc.at
		if got := knows(user); got != tc.want {
			t.Errorf("at %v the browser is known: %t, want %t", tc.at, got, tc.want)
		}
		if knows(&changed) || knows(&other) || knows(nil) {
			t.Errorf("at %v the browser is known for another password or user", tc.at)
		}
	}
}

// TestExpiredMarkDoesNotStopALogin has a mark from longer ago than its lifetime.
func TestExpiredMarkDoesNotStopALogin(t *testing.T) {
	st, ts, _, ui := newTestWebUI(t, trustLoopback)
	alice := seedUser(t, st, testAlice, "pw")
	real := ui.sessions.now
	ui.sessions.now = func() time.Time { return real().Add(-browserTTL - time.Minute) }
	mark := loginCookie(ui.sessions, alice)
	ui.sessions.now = real
	if code := postLogin(t, ts, "pw", ownerAddress, mark).StatusCode; code != http.StatusFound {
		t.Errorf("a valid login with an expired mark: %d, want 302", code)
	}
	for range maxFailedLogins {
		postLogin(t, ts, "wrong", badAddress, mark)
	}
	if code := postLogin(t, ts, "pw", badAddress, mark).StatusCode; code != http.StatusTooManyRequests {
		t.Errorf("an expired mark has its own limit: %d, want 429", code)
	}
}

func TestPasswordChangeKeepsThisBrowserKnown(t *testing.T) {
	st, ts, _, ui := newTestWebUI(t)
	alice := seedUser(t, st, testAlice, "old-password")
	cookie := login(t, ts, testAlice, "old-password")
	form := url.Values{currentField: {"old-password"}, pwField: {newPw}, pw2Field: {newPw}}
	resp := duringPasswordCheck(t, ui, ui.handlePasswordChange, form, cookie, func() {})
	_ = resp.Body.Close()
	if code, _ := settingsBody(t, ts, sessionCookie(resp)); code != http.StatusOK {
		t.Fatalf("this browser after the change: %d", code)
	}
	changed, err := st.UserByID(t.Context(), alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/login", nil)
	r.AddCookie(markOf(t, resp))
	if _, known := ui.sessions.knownBrowser(r, changed); !known {
		t.Error("the browser that changed the password is not known any more")
	}
}
