package upstream

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// answerCallback is the browser of the user: it opens the callback address of
// the link with the query that change returns.
func answerCallback(change func(state string) url.Values) func(string) error {
	return openCallback(func(state string) string { return change(state).Encode() })
}

func openCallback(query func(state string) string) func(string) error {
	return func(authorize string) error {
		u, err := url.Parse(authorize)
		if err != nil {
			return err
		}
		q := u.Query()
		go func() {
			resp, err := http.Get(q.Get("redirect_uri") + "?" + query(q.Get("state")))
			if err == nil { // Link can end before the page is sent
				_ = resp.Body.Close()
			}
		}()
		return nil
	}
}

func callback(code, state string) url.Values { return url.Values{"code": {code}, "state": {state}} }

func TestLinkFromTheCommandLine(t *testing.T) {
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"access_token":"from-cli"}`)
	}))
	t.Cleanup(tokens.Close)
	pool := NewPool([]config.UpstreamConfig{{Name: "linkable", URL: "https://mcp.invalid", Users: []string{"alice"},
		OAuth: &config.UpstreamOAuthConfig{AuthorizeURL: unusedAuthorize, TokenURL: tokens.URL, ClientID: testClientID}}},
		st, tokens.Client(), nil)
	u, err := pool.Get("linkable")
	if err != nil {
		t.Fatal(err)
	}
	for want, change := range map[string]func(state string) url.Values{
		"state mismatch":  func(string) url.Values { return callback("c", "other") },
		"missing code":    func(state string) url.Values { return callback("", state) },
		"authorize error": func(string) url.Values { return url.Values{"error": {"access_denied"}} },
	} {
		err := u.Link(t.Context(), LinkOptions{OpenBrowser: answerCallback(change)})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
	if _, err := st.GetUpstreamToken(t.Context(), "linkable", ""); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("a refused link stored a token: %v", err)
	}
	var out strings.Builder
	good := func(state string) url.Values { return callback("c", state) }
	if err := u.Link(t.Context(), LinkOptions{Stdout: &out, OpenBrowser: answerCallback(good)}); err != nil {
		t.Fatal(err)
	}
	if tok, err := st.GetUpstreamToken(t.Context(), "linkable", ""); err != nil || tok.AccessToken != "from-cli" ||
		!strings.Contains(out.String(), "Linked upstream") {
		t.Errorf("the link is not stored: %v", err)
	}
	if !slices.Equal(pool.Names(), []string{"linkable"}) || len(pool.All()) != 1 {
		t.Errorf("pool has %q", pool.Names())
	}
	if _, err := pool.GetFor("bob", "linkable"); !errors.Is(err, ErrUnknownUpstream) {
		t.Errorf("another user gets the upstream: %v", err)
	}
}

func TestCommandLineLinkNeedsTheIssuer(t *testing.T) {
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var exchanges atomic.Int32
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		exchanges.Add(1)
		_, _ = io.WriteString(w, `{"access_token":"at"}`)
	}))
	t.Cleanup(tokens.Close)
	const idp = "https://idp.invalid"
	for name, tc := range map[string]struct {
		issuer, query string
		linked        bool
	}{
		"another path, default":     {"", "&iss=" + idp + "/a", false},
		"twice, with a path":        {"", "&iss=" + idp + "&iss=" + idp + "/a", false},
		"invalid escape":            {"", "&iss=" + idp + "%zz", false},
		"error of another server":   {"", "&error=access_denied&iss=" + idp + "/a", false},
		"own origin":                {"", "&iss=" + idp, true},
		"legacy server without iss": {"", "", true},
		"configured, other tenant":  {idp + "/a", "&iss=" + idp + "/b", false},
		"configured, absent":        {idp + "/a", "", false},
		"configured, exact":         {idp + "/a", "&iss=" + idp + "/a", true},
	} {
		if err := st.DeleteUpstreamToken(t.Context(), "tenant", ""); err != nil {
			t.Fatal(err)
		}
		before := exchanges.Load()
		u := NewFromConfig(config.UpstreamConfig{Name: "tenant", URL: "https://mcp.invalid",
			OAuth: &config.UpstreamOAuthConfig{AuthorizeURL: idp + "/a/authorize", TokenURL: tokens.URL,
				ClientID: testClientID, Issuer: tc.issuer}}, st, tokens.Client(), nil)
		err := u.Link(t.Context(), LinkOptions{OpenBrowser: openCallback(func(state string) string {
			return "code=c&state=" + state + tc.query
		})})
		_, stored := st.GetUpstreamToken(t.Context(), "tenant", "")
		exchanged := exchanges.Load() > before
		if (err == nil) != tc.linked || exchanged != tc.linked || (stored == nil) != tc.linked {
			t.Errorf("%s: %v, code exchanged %t, token %v, want linked %t", name, err, exchanged, stored, tc.linked)
		}
	}
}
