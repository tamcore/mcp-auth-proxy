package server

import (
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	nextState     = "desktop + / & flow"
	nextChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
	nextRedirect  = "http://127.0.0.1:1/cb"
)

func newLoginNextServer(t *testing.T) *httptest.Server {
	t.Helper()
	srv := newTestSrvLogged(t, nil, func(c *config.Config) {
		c.OAuth.Clients = []config.ClientConfig{{ClientID: "c1", Name: "Client", RedirectURIs: []string{nextRedirect}}}
	})
	hash, err := store.HashPassword("pw")
	if err != nil {
		t.Fatal(err)
	}
	u := &store.User{ID: "u_1", Username: "alice", PasswordHash: hash, CreatedAt: time.Now().UTC()}
	if err := srv.webuiStore().CreateUser(t.Context(), u); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return ts
}

func stepClient(t *testing.T) *http.Client {
	t.Helper()
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

// location asserts a 302 and returns its parsed target.
func location(t *testing.T, resp *http.Response, err error) *url.URL {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status %d, want 302", resp.StatusCode)
	}
	loc, err := resp.Location()
	if err != nil {
		t.Fatal(err)
	}
	return loc
}

// authorizeForm holds the fields that authorize and consent requests share.
func authorizeForm() url.Values {
	return url.Values{"response_type": {"code"}, "client_id": {"c1"}, "redirect_uri": {nextRedirect},
		"state": {nextState}, "code_challenge": {nextChallenge}, "code_challenge_method": {"S256"}}
}

func assertAuthorizeQuery(t *testing.T, got url.Values) {
	t.Helper()
	for k, want := range authorizeForm() {
		if got.Get(k) != want[0] {
			t.Errorf("%s = %q, want %q", k, got.Get(k), want[0])
		}
	}
}

func TestLoginKeepsTheWholeAuthorizeRequest(t *testing.T) {
	esc := url.QueryEscape
	client := "response_type=code&client_id=c1&redirect_uri=" + esc(nextRedirect)
	pkce := "code_challenge_method=S256&code_challenge=" + nextChallenge + "&state=" + esc(nextState)
	for name, query := range map[string]string{"client first": client + "&" + pkce, "state first": pkce + "&" + client} {
		t.Run(name, func(t *testing.T) {
			ts, c := newLoginNextServer(t), stepClient(t)
			resp, err := c.Get(ts.URL + "/oauth/authorize?" + query)
			login := location(t, resp, err)
			if login.Path != "/login" || login.Query().Has("expired") {
				t.Fatalf("location %s", login)
			}
			resp, err = c.PostForm(ts.URL+"/login", url.Values{
				"username": {"alice"}, "password": {"pw"}, "next": {login.Query().Get("next")}})
			back := location(t, resp, err)
			if back.Path != "/oauth/authorize" {
				t.Fatalf("after login: %s", back)
			}
			assertAuthorizeQuery(t, back.Query())
			resp, err = c.Get(back.String())
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK {
				t.Fatalf("consent after login: %d", resp.StatusCode)
			}
		})
	}
}

func TestExpiredConsentRestartsAtAuthorize(t *testing.T) {
	ts, c := newLoginNextServer(t), stepClient(t)
	form := authorizeForm()
	form.Set("label", "my laptop")
	resp, err := c.PostForm(ts.URL+"/oauth/consent", form)
	login := location(t, resp, err)
	next, err := url.Parse(login.Query().Get("next"))
	if err != nil {
		t.Fatal(err)
	}
	if next.Path != "/oauth/authorize" || next.IsAbs() || next.Host != "" {
		t.Fatalf("next = %s", next)
	}
	assertAuthorizeQuery(t, next.Query())
	resp, err = c.Get(login.String())
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(body), "Your session ended") {
		t.Fatal("login page does not explain the restart")
	}
}
