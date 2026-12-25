package webui

import (
	"net/http"
	"net/url"
	"testing"
)

func TestLoginOpensOnlyCleanLocalPaths(t *testing.T) {
	st, ts := newTestUI(t)
	user := seedUser(t, st, testAlice, "pw")
	passkey := newAuthenticator(t, user.ID, "pk_alice")
	passkey.store(t, st)

	const start = "/"
	query := "/oauth/authorize?client_id=c&state=a%5Cb%09c&scope=x+y"
	for next, want := range map[string]string{
		"":                   start,
		"https://evil.test/": start,
		"//evil.test":        start,
		"/\\evil.test":       start,
		"/\t/evil.test":      start,
		"/\n/evil.test":      start,
		"/\r\n/evil.test":    start,
		"/\t\\evil.test":     start,
		"/settings\\x":       start,
		"/settings\x00":      start,
		"/settings\x7f":      start,
		"/settings\u0085":    start,
		"/portal/audit?q=1":  "/portal/audit?q=1",
		query:                query,
	} {
		form := url.Values{userField: {testAlice}, pwField: {"pw"}, "next": {next}}
		resp, err := noRedirectClient().PostForm(ts.URL+"/login", form)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if got := resp.Header.Get("Location"); resp.StatusCode != http.StatusFound || got != want {
			t.Errorf("password login, next %q: %d %q, want %q", next, resp.StatusCode, got, want)
		}
		if code, got, _ := passkey.login(t, ts, next); code != http.StatusOK || got != want {
			t.Errorf("passkey login, next %q: %d %q, want %q", next, code, got, want)
		}
	}
}
