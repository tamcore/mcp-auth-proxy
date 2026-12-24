package webui

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	topicField = "topic"
	tokenField = "token"
	newToken1  = "tk_new"
	noToken    = "(none)"
	nextTopic  = "second-topic"
	otherErr   = "belongs to another server"
)

// publisher is a fake ntfy server that records the token of every publish and
// can refuse them.
type publisher struct {
	mu     sync.Mutex
	tokens []string
	refuse bool
	url    string
}

func newPublisher(t *testing.T) *publisher {
	t.Helper()
	p := &publisher{}
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		defer p.mu.Unlock()
		if r.URL.Path == "/v1/health" {
			_, _ = w.Write([]byte(`{"healthy":true}`))
			return
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok {
			token = noToken
		}
		p.tokens = append(p.tokens, token)
		if p.refuse {
			w.WriteHeader(http.StatusForbidden)
		}
	}))
	t.Cleanup(ts.Close)
	p.url = ts.URL
	return p
}

func (p *publisher) seen() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.tokens)
}

func TestPushTargetTokenChoice(t *testing.T) {
	for name, tc := range map[string]struct {
		mode, token string
		other       bool   // save for another server than the stored target's
		refuse      bool   // the server rejects the test push
		saved       string // token after the request
		tested      string // token of the test push, empty for no push at all
		wantErr     string
	}{
		"keep on the same server":    {mode: tokenKeep, saved: secretToken, tested: secretToken},
		"keep on another server":     {mode: tokenKeep, other: true, saved: secretToken, wantErr: otherErr},
		"keep but a token was typed": {mode: tokenKeep, token: newToken1, saved: secretToken, wantErr: "is not selected"},
		"replace":                    {mode: tokenReplace, token: newToken1, saved: newToken1, tested: newToken1},
		"replace on another server": {mode: tokenReplace, token: newToken1, other: true,
			saved: newToken1, tested: newToken1},
		"replace without a token": {mode: tokenReplace, saved: secretToken, wantErr: "enter the new access token"},
		"replace is refused": {mode: tokenReplace, token: newToken1, refuse: true,
			saved: secretToken, tested: newToken1, wantErr: "test push failed"},
		"clear":                       {mode: tokenClear, tested: noToken},
		"clear on another server":     {mode: tokenClear, other: true, tested: noToken},
		"unknown option":              {mode: "x", saved: secretToken, wantErr: "unknown access token option"},
		"script, same server":         {saved: secretToken, tested: secretToken},
		"script, another server":      {other: true, saved: secretToken, wantErr: otherErr},
		"script, token for the other": {token: newToken1, other: true, saved: newToken1, tested: newToken1},
	} {
		t.Run(name, func(t *testing.T) {
			st, ts := newTestUI(t)
			bob := seedUser(t, st, testBob, linkPw)
			first, target := newPublisher(t), newPublisher(t)
			if !tc.other {
				target = first
			}
			target.refuse = tc.refuse
			before := &store.UserNotify{UserID: bob.ID, URL: first.url, Topic: secretTopic, Token: secretToken}
			if err := st.SaveUserNotify(t.Context(), before); err != nil {
				t.Fatal(err)
			}
			form := url.Values{urlField: {target.url + "/"}, topicField: {nextTopic}, tokenField: {tc.token}}
			if tc.mode != "" {
				form.Set(tokenModeField, tc.mode)
			}
			code, body := postForm(t, ts, login(t, ts, testBob, linkPw), "/portal/notify", form)

			after, err := st.GetUserNotify(t.Context(), bob.ID)
			if err != nil {
				t.Fatal(err)
			}
			if tc.wantErr == "" {
				if code != http.StatusSeeOther || after.URL != target.url || after.Topic != nextTopic {
					t.Errorf("status %d, saved %s/%s", code, after.URL, after.Topic)
				}
			} else {
				assertRefused(t, code, body, tc.wantErr, target.url)
				if after.URL != before.URL || after.Topic != before.Topic {
					t.Errorf("a refused target replaced the saved one: %s/%s", after.URL, after.Topic)
				}
			}
			if after.Token != tc.saved {
				t.Errorf("saved token %q, want %q", after.Token, tc.saved)
			}
			var want []string
			if tc.tested != "" {
				want = []string{tc.tested}
			}
			if got := target.seen(); !slices.Equal(got, want) {
				t.Errorf("tokens of the test push: %q, want %q", got, want)
			}
		})
	}
}

// assertRefused checks the settings page after an error: reason, kept input,
// and no token on the page.
func assertRefused(t *testing.T, code int, body, reason, entered string) {
	t.Helper()
	if code != http.StatusBadRequest || !strings.Contains(body, reason) ||
		!strings.Contains(body, "Your saved push target is still in use.") {
		t.Errorf("status %d; the page does not explain %q", code, reason)
	}
	if !strings.Contains(body, `value="`+entered+`/"`) || !strings.Contains(body, `value="`+nextTopic+`"`) {
		t.Error("the form lost the entered server or topic")
	}
	if strings.Contains(body, secretToken) || strings.Contains(body, newToken1) {
		t.Error("the page contains a token")
	}
}

func TestKeepWithoutASavedTargetIsRefused(t *testing.T) {
	st, ts := newTestUI(t)
	seedUser(t, st, testBob, linkPw)
	form := url.Values{urlField: {newPublisher(t).url}, topicField: {"t"}, tokenModeField: {tokenKeep}}
	code, body := postForm(t, ts, login(t, ts, testBob, linkPw), "/portal/notify", form)
	if code != http.StatusBadRequest || !strings.Contains(body, "no saved push target") ||
		strings.Contains(body, "still in use") {
		t.Fatalf("status %d", code)
	}
}

// checkedMode returns the preselected token option of the settings page.
func checkedMode(t *testing.T, body string) string {
	t.Helper()
	m := regexp.MustCompile(`name="token_mode" value="([a-z]+)" checked`).FindAllStringSubmatch(body, -1)
	if len(m) != 1 {
		t.Fatalf("%d options are preselected, want 1", len(m))
	}
	return m[0][1]
}

func TestRefusedFormKeepsTheTokenChoice(t *testing.T) {
	for name, tc := range map[string]struct {
		mode, token string // the first, refused request
		retry       string // token entered again for the retry
		saved       string
		tested      string
	}{
		"clear":   {mode: tokenClear, saved: "", tested: noToken},
		"replace": {mode: tokenReplace, token: newToken1, retry: newToken1, saved: newToken1, tested: newToken1},
		"keep":    {mode: tokenKeep, saved: secretToken, tested: secretToken},
	} {
		t.Run(name, func(t *testing.T) {
			st, ts := newTestUI(t)
			bob := seedUser(t, st, testBob, linkPw)
			p := newPublisher(t)
			before := &store.UserNotify{UserID: bob.ID, URL: p.url, Topic: secretTopic, Token: secretToken}
			if err := st.SaveUserNotify(t.Context(), before); err != nil {
				t.Fatal(err)
			}
			cookie := login(t, ts, testBob, linkPw)
			form := url.Values{urlField: {p.url}, topicField: {"not a topic"}, tokenModeField: {tc.mode}, tokenField: {tc.token}}
			code, body := postForm(t, ts, cookie, "/portal/notify", form)
			if code != http.StatusBadRequest || strings.Contains(body, newToken1) || strings.Contains(body, secretToken) {
				t.Fatalf("status %d, or a token is on the page", code)
			}
			if n, err := st.GetUserNotify(t.Context(), bob.ID); err != nil || n.Topic != secretTopic || n.Token != secretToken {
				t.Fatalf("the refused form changed the saved target: %v", err)
			}

			form = url.Values{urlField: {p.url}, topicField: {nextTopic}, tokenField: {tc.retry},
				tokenModeField: {checkedMode(t, body)}}
			if code, _ := postForm(t, ts, cookie, "/portal/notify", form); code != http.StatusSeeOther {
				t.Fatalf("retry: status %d", code)
			}
			n, err := st.GetUserNotify(t.Context(), bob.ID)
			if err != nil || n.Token != tc.saved || n.Topic != nextTopic {
				t.Errorf("after the retry the saved choice is wrong: %v", err)
			}
			if got := p.seen(); !slices.Equal(got, []string{tc.tested}) {
				t.Errorf("tokens of the test push: %q, want %q", got, tc.tested)
			}
		})
	}
}
