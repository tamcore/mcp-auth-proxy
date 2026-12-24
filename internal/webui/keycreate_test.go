package webui

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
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

func TestUsedFormStaysUsedAfterItsKeyIsGone(t *testing.T) {
	dir := t.TempDir()
	form := url.Values{labelField: {testClaude}, upstreamField: {testEcho}, submissionField: {"one-form"}}
	for _, restarted := range []bool{false, true} {
		st, ts, _, _ := newTestWebUIIn(t, dir)
		if !restarted {
			seedUser(t, st, testAlice, linkPw)
		}
		cookie := login(t, ts, testAlice, linkPw)
		if !restarted {
			getBody(t, ts, cookie, createKey(t, ts, cookie, form))
			removeOnlyKey(t, st)
		}
		body := getBody(t, ts, cookie, createKey(t, ts, cookie, form))
		if tokenRE.MatchString(body) || !strings.Contains(body, "This form was already used") {
			t.Errorf("restarted=%t: the used form returned a token or no explanation", restarted)
		}
		if keys, err := st.ListKeys(t.Context()); err != nil || len(keys) != 0 {
			t.Errorf("restarted=%t: the used form created %d keys, %v", restarted, len(keys), err)
		}
		ts.Close()
		_ = st.Close()
	}
}

func TestUnopenedResultOfADeadKeyShowsNoToken(t *testing.T) {
	for name, remove := range map[string]bool{"revoked": false, "removed": true} {
		t.Run(name, func(t *testing.T) {
			st, ts := newTestUI(t)
			seedUser(t, st, testAlice, linkPw)
			cookie := login(t, ts, testAlice, linkPw)
			form := url.Values{labelField: {testClaude}, upstreamField: {testEcho}, submissionField: {"one-form"}}
			result := createKey(t, ts, cookie, form)
			left := 0
			if remove {
				removeOnlyKey(t, st)
			} else {
				left = 1
				keys, err := st.ListKeys(t.Context())
				if err != nil || len(keys) != 1 {
					t.Fatalf("keys: %d, %v", len(keys), err)
				}
				if err := st.RevokeKey(t.Context(), keys[0].ID, time.Now().UTC()); err != nil {
					t.Fatal(err)
				}
			}
			for step, path := range []string{result, createKey(t, ts, cookie, form)} {
				body := getBody(t, ts, cookie, path)
				if tokenRE.MatchString(body) || !strings.Contains(body, "This form was already used") {
					t.Errorf("step %d: the page shows a dead token or no explanation", step)
				}
			}
			if keys, err := st.ListKeys(t.Context()); err != nil || len(keys) != left {
				t.Errorf("%d keys, want %d, %v", len(keys), left, err)
			}
		})
	}
}

func removeOnlyKey(t *testing.T, st *store.Store) {
	t.Helper()
	keys, err := st.ListKeys(t.Context())
	if err != nil || len(keys) != 1 {
		t.Fatalf("keys: %d, %v", len(keys), err)
	}
	if err := st.RevokeKey(t.Context(), keys[0].ID, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteRevokedKey(t.Context(), keys[0].ID, *keys[0].UserID); err != nil {
		t.Fatal(err)
	}
}

func TestNewTokenOnlyForItsOwnerAndOnlyBriefly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tokens := &newTokens{m: map[string]newToken{}}
		waiting := func() int {
			tokens.mu.Lock()
			defer tokens.mu.Unlock()
			return len(tokens.m)
		}
		tokens.put("k_1", newToken{token: "a", userID: testAlice})
		if tokens.take("k_1", testBob) != "" || tokens.take("k_unknown", testAlice) != "" {
			t.Fatal("a token went to another user or key")
		}
		if got := tokens.take("k_1", testAlice); got != "a" {
			t.Fatalf("owner got %q", got)
		}
		if tokens.take("k_1", testAlice) != "" {
			t.Fatal("the token was handed out twice")
		}
		tokens.put("k_2", newToken{token: "b", userID: testAlice})
		time.Sleep(newTokenTTL - time.Second)
		synctest.Wait()
		if waiting() != 1 {
			t.Fatal("the token went away early")
		}
		time.Sleep(time.Second)
		synctest.Wait()
		if waiting() != 0 {
			t.Fatal("an unclaimed token stays in memory without a request")
		}
	})
}

// TestSubmissionKeyIDIsStable has an ID that an earlier build derived: a form
// that was used before an upgrade must stay used.
func TestSubmissionKeyIDIsStable(t *testing.T) {
	sum := sha256.Sum256([]byte("key-submission\x00u_1\x00form"))
	if got, want := submissionKeyID("u_1", "form"), "k_"+hex.EncodeToString(sum[:8]); got != want {
		t.Fatalf("ID %s, want %s", got, want)
	}
}
