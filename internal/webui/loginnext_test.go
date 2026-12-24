package webui

import (
	"net/http"
	"net/url"
	"testing"
)

func TestRequireSendsLoginToAGetStep(t *testing.T) {
	const callback = "/portal/upstream/callback?code=a%2Bb&state=x%26y"
	_, ts := newTestUI(t)
	for _, tc := range []struct{ method, path, next, expired string }{
		{http.MethodGet, callback, callback, ""},
		{http.MethodGet, "/settings", "/settings", ""},
		{http.MethodPost, "/portal/key/revoke", "/", "1"},
	} {
		req, err := http.NewRequest(tc.method, ts.URL+tc.path, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := noRedirectClient().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		loc, err := url.Parse(resp.Header.Get("Location"))
		if err != nil {
			t.Fatal(err)
		}
		q := loc.Query()
		if loc.Path != "/login" || q.Get("next") != tc.next || q.Get("expired") != tc.expired {
			t.Errorf("%s %s: location %s", tc.method, tc.path, loc)
		}
	}
}
