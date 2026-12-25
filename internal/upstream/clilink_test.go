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
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// answerCallback is the browser of the user: it opens the callback address of
// the link with the query that change returns.
func answerCallback(change func(state string) url.Values) func(string) error {
	return func(authorize string) error {
		u, err := url.Parse(authorize)
		if err != nil {
			return err
		}
		q := u.Query()
		go func() {
			resp, err := http.Get(q.Get("redirect_uri") + "?" + change(q.Get("state")).Encode())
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
