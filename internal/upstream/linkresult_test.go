package upstream

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// newLinkable is an upstream whose token endpoint is exchange.
func newLinkable(t *testing.T, exchange http.HandlerFunc) *Upstream {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	tokens := httptest.NewServer(exchange)
	t.Cleanup(tokens.Close)
	return NewFromConfig(config.UpstreamConfig{Name: "from-cli", URL: unusedOrigin,
		OAuth: &config.UpstreamOAuthConfig{AuthorizeURL: unusedAuthorize, TokenURL: tokens.URL,
			ClientID: testClientID}}, st, tokens.Client(), nil)
}

// callbackAddress returns the callback address of a link with this query and the
// state of the link.
func callbackAddress(t *testing.T, authorize, query string) string {
	t.Helper()
	u, err := url.Parse(authorize)
	if err != nil {
		t.Error(err)
		return ""
	}
	return u.Query().Get("redirect_uri") + "?state=" + u.Query().Get("state") + "&" + query
}

type browserAnswer struct {
	status int
	body   string
	err    error
}

func browse(address string) browserAnswer {
	resp, err := http.Get(address)
	if err != nil {
		return browserAnswer{err: err}
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return browserAnswer{resp.StatusCode, string(body), err}
}

// TestBrowserSeesTheResultOfALink repeats each case, because the answer used to
// race with the end of the command.
func TestBrowserSeesTheResultOfALink(t *testing.T) {
	const detail, notLinked = "detail-of-the-server", "Not linked."
	for name, tc := range map[string]struct {
		query    string
		exchange int
		status   int
		says     string
	}{
		"a link":          {"code=c", http.StatusOK, http.StatusOK, `Linked upstream "from-cli".`},
		"failed exchange": {"code=c", http.StatusBadRequest, http.StatusBadGateway, notLinked},
		"refused":         {"error=access_denied", http.StatusOK, http.StatusBadGateway, notLinked},
		"no code":         {"", http.StatusOK, http.StatusBadGateway, notLinked},
	} {
		u := newLinkable(t, func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.exchange)
			_, _ = io.WriteString(w, `{"access_token":"at","error":"`+detail+`"}`)
		})
		for range 50 {
			answers := make(chan browserAnswer, 1)
			err := u.Link(t.Context(), LinkOptions{OpenBrowser: func(authorize string) error {
				go func() { answers <- browse(callbackAddress(t, authorize, tc.query)) }()
				return nil
			}})
			if (err == nil) != (tc.status == http.StatusOK) {
				t.Errorf("%s: %v", name, err)
			}
			got := <-answers
			if got.err != nil || got.status != tc.status || !strings.HasPrefix(got.body, tc.says) ||
				strings.Contains(got.body, detail) || strings.Contains(got.body, "access_denied") {
				t.Fatalf("%s: the browser got %+v", name, got)
			}
		}
	}
}

// TestSecondCallbackChangesNothing sends it while the code is exchanged.
func TestSecondCallbackChangesNothing(t *testing.T) {
	second := make(chan browserAnswer, 1)
	addresses := make(chan string, 1)
	u := newLinkable(t, func(w http.ResponseWriter, _ *http.Request) {
		second <- browse(<-addresses)
		_, _ = io.WriteString(w, `{"access_token":"at"}`)
	})
	first := make(chan browserAnswer, 1)
	err := u.Link(t.Context(), LinkOptions{OpenBrowser: func(authorize string) error {
		addresses <- callbackAddress(t, authorize, "error=access_denied")
		go func() { first <- browse(callbackAddress(t, authorize, "code=c")) }()
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	if got := <-second; got.err != nil || got.status != http.StatusConflict {
		t.Errorf("the second request got %+v", got)
	}
	if got := <-first; got.err != nil || got.status != http.StatusOK {
		t.Errorf("the first request got %+v", got)
	}
}
