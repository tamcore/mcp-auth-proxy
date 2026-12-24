package webui

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// createKey posts the create form and returns where the browser goes next.
func createKey(t *testing.T, ts *httptest.Server, cookie *http.Cookie, form url.Values) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodPost, ts.URL+"/portal/key", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	loc := resp.Header.Get("Location")
	if resp.StatusCode != http.StatusSeeOther || strings.Contains(string(body)+loc, "mak_") {
		t.Fatalf("create: status %d, location %q; want 303 without the token", resp.StatusCode, loc)
	}
	return loc
}

func getBody(t *testing.T, ts *httptest.Server, cookie *http.Cookie, path string) string {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, ts.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(cookie)
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("GET %s: status %d, Cache-Control %q", path, resp.StatusCode, resp.Header.Get("Cache-Control"))
	}
	return string(body)
}

var (
	tokenRE      = regexp.MustCompile(`mak_[0-9a-f]{64}`)
	submissionRE = regexp.MustCompile(`name="submission" value="([^"]+)"`)
)

func TestOneFormCreatesOneKey(t *testing.T) {
	st, ts := newTestUI(t)
	seedUser(t, st, testAlice, linkPw)
	cookie := login(t, ts, testAlice, linkPw)
	m := submissionRE.FindStringSubmatch(getBody(t, ts, cookie, "/"))
	if m == nil {
		t.Fatal("the create form has no submission ID")
	}
	form := url.Values{labelField: {testClaude}, upstreamField: {testEcho}, submissionField: {m[1]}}

	var mu sync.Mutex
	targets := map[string]bool{}
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			loc := createKey(t, ts, cookie, form)
			mu.Lock()
			defer mu.Unlock()
			targets[loc] = true
		})
	}
	wg.Wait()
	keys, err := st.ListKeys(t.Context())
	if err != nil || len(keys) != 1 || len(targets) != 1 {
		t.Fatalf("5 submissions of one form: %d keys, targets %v, %v", len(keys), targets, err)
	}
	result := createKey(t, ts, cookie, form)
	if !tokenRE.MatchString(getBody(t, ts, cookie, result)) {
		t.Fatal("the repeated submission lost the token")
	}
	for _, path := range []string{result, "/", createKey(t, ts, cookie, form)} {
		if tokenRE.MatchString(getBody(t, ts, cookie, path)) {
			t.Fatalf("%s shows a token that was already shown", path)
		}
	}
	if !strings.Contains(getBody(t, ts, cookie, result), "cannot be shown again") {
		t.Fatal("the refreshed result does not explain the missing token")
	}
	next := submissionRE.FindStringSubmatch(getBody(t, ts, cookie, "/"))
	form.Set(submissionField, next[1])
	if loc := createKey(t, ts, cookie, form); loc == result {
		t.Fatal("a freshly rendered form must create another key")
	}
}

func TestNewTokenOnlyForItsOwnerAndOnlyBriefly(t *testing.T) {
	now := time.Now()
	n := &newTokens{m: map[string]newToken{}}
	n.put("k_1", newToken{token: "a", userID: testAlice, deadline: now.Add(newTokenTTL)}, now)
	if got := n.take("k_1", testBob, now); got != "" {
		t.Fatal("another user got the token")
	}
	if got := n.take("k_1", testAlice, now); got != "a" {
		t.Fatalf("owner got %q", got)
	}
	if got := n.take("k_1", testAlice, now); got != "" {
		t.Fatal("the token was handed out twice")
	}
	n.put("k_2", newToken{token: "b", userID: testAlice, deadline: now.Add(newTokenTTL)}, now)
	if got := n.take("k_2", testAlice, now.Add(newTokenTTL)); got != "" {
		t.Fatal("an old token was still handed out")
	}
	n.put("k_3", newToken{token: "c", userID: testAlice, deadline: now.Add(newTokenTTL)}, now)
	n.put("k_4", newToken{token: "d", userID: testAlice, deadline: now.Add(2 * newTokenTTL)}, now.Add(newTokenTTL))
	if len(n.m) != 1 {
		t.Fatalf("expired tokens stay in memory: %d entries", len(n.m))
	}
}
