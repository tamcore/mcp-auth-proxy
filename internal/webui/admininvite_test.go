package webui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

var inviteRE = regexp.MustCompile(`/invite/([0-9a-f]{48})`)

// newAdminUI has alice as admin with a password and bob without one.
func newAdminUI(t *testing.T) (*store.Store, *httptest.Server, *http.Cookie) {
	t.Helper()
	st, ts := newTestUI(t)
	seedUser(t, st, testAlice, linkPw)
	if _, err := st.EnsureConfigUsers(t.Context(), []string{testAlice, testBob}, []string{testAlice},
		time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	return st, ts, login(t, ts, testAlice, linkPw)
}

func userID(t *testing.T, st *store.Store, name string) string {
	t.Helper()
	u, err := st.UserByName(t.Context(), name)
	if err != nil {
		t.Fatal(err)
	}
	return u.ID
}

// mintInvite submits the invite form and returns the result page's address.
func mintInvite(t *testing.T, ts *httptest.Server, cookie *http.Cookie, form url.Values) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/admin/invite", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || inviteRE.MatchString(loc) {
		t.Fatal("want a 303 that does not carry the link")
	}
	return loc
}

// linkOn returns the invite token that the page shows, "" for none. Failures
// never print it.
func linkOn(t *testing.T, ts *httptest.Server, cookie *http.Cookie, path string) string {
	t.Helper()
	if m := inviteRE.FindStringSubmatch(getBody(t, ts, cookie, path)); m != nil {
		return m[1]
	}
	return ""
}

func TestInviteFormWorksOnce(t *testing.T) {
	st, ts, cookie := newAdminUI(t)
	form := url.Values{"id": {userID(t, st, testBob)}, submissionField: {"invite-form"}}
	result := mintInvite(t, ts, cookie, form)
	if again := mintInvite(t, ts, cookie, form); again != result {
		t.Fatal("a double submission leads to another result")
	}
	first := linkOn(t, ts, cookie, result)
	if first == "" {
		t.Fatal("the link is not shown")
	}
	for _, path := range []string{result, "/admin", mintInvite(t, ts, cookie, form)} {
		if linkOn(t, ts, cookie, path) != "" {
			t.Error("a link is shown a second time")
		}
	}
	if !strings.Contains(getBody(t, ts, cookie, result), "cannot be shown again") {
		t.Error("the refreshed result does not explain the missing link")
	}
	if _, err := st.InviteUser(t.Context(), first, time.Now().UTC()); err != nil {
		t.Errorf("the first link must still work: %v", err)
	}

	form.Set(submissionField, "another-form")
	second := linkOn(t, ts, cookie, mintInvite(t, ts, cookie, form))
	if second == "" || second == first {
		t.Fatal("a new form must create a new link")
	}
	if _, err := st.InviteUser(t.Context(), first, time.Now().UTC()); err == nil {
		t.Error("a deliberate replacement must invalidate the earlier link")
	}
}

func TestInviteResultIsHiddenOnceItIsDead(t *testing.T) {
	st, ts, cookie := newAdminUI(t)
	bob := userID(t, st, testBob)
	replaced := mintInvite(t, ts, cookie, url.Values{"id": {bob}, submissionField: {"form-1"}})
	current := mintInvite(t, ts, cookie, url.Values{"id": {bob}, submissionField: {"form-2"}})
	if linkOn(t, ts, cookie, replaced) != "" {
		t.Error("a replaced link is shown")
	}
	if linkOn(t, ts, cookie, current) == "" {
		t.Error("the current link is not shown")
	}
}

func TestInviteUserFollowsTheInviteLifecycle(t *testing.T) {
	st, _, _ := newAdminUI(t)
	now := time.Now().UTC()
	token, err := st.CreateInvite(t.Context(), userID(t, st, testBob), now)
	if err != nil {
		t.Fatal(err)
	}
	if u, err := st.InviteUser(t.Context(), token, now); err != nil || u.Username != testBob {
		t.Fatalf("fresh invite: %v", err)
	}
	if _, err := st.InviteUser(t.Context(), token, now.Add(7*24*time.Hour)); err == nil {
		t.Error("an expired invite is still valid")
	}
	if _, err := st.ConsumeInvite(t.Context(), token, "hash", now, now); err != nil {
		t.Fatal(err)
	}
	if _, err := st.InviteUser(t.Context(), token, now); err == nil {
		t.Error("a used invite is still valid")
	}
}

func TestInviteResultNamesTheUserAndTheKind(t *testing.T) {
	st, ts, cookie := newAdminUI(t)
	for name, want := range map[string]string{
		testBob:   "Invite link for " + testBob,
		testAlice: "Password reset link for " + testAlice,
	} {
		result := mintInvite(t, ts, cookie, url.Values{"id": {userID(t, st, name)}})
		if body := getBody(t, ts, cookie, result); !strings.Contains(body, want) {
			t.Errorf("the result for %s does not say %q", name, want)
		}
	}
}
