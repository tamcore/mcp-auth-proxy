package upstream

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestTokenIsNotSentToAnotherServer(t *testing.T) {
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var withToken atomic.Int32
	server := func() string {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Authorization") != "" {
				withToken.Add(1)
			}
			_, _ = io.WriteString(w, `{"access_token":"issued","refresh_token":"r"}`)
		}))
		t.Cleanup(ts.Close)
		return ts.URL
	}
	address, tokens := server(), server()
	linked := config.UpstreamConfig{Name: "named", URL: address, Headers: map[string]string{"X-Team": "a"},
		OAuth: &config.UpstreamOAuthConfig{AuthorizeURL: unusedAuthorize, TokenURL: tokens, ClientID: testClientID}}
	if err := NewFromConfig(linked, st, nil, nil).FinishLink(t.Context(), &AuthRequest{}, "code"); err != nil {
		t.Fatal(err)
	}
	other := *linked.OAuth
	other.TokenURL = server()
	scopes := *linked.OAuth
	scopes.Scopes, scopes.ClientID = []string{"more"}, "another-client"
	for name, tc := range map[string]struct {
		change func(c *config.UpstreamConfig)
		fits   bool
	}{
		"unchanged":            {func(*config.UpstreamConfig) {}, true},
		"other header, scopes": {func(c *config.UpstreamConfig) { c.Headers, c.OAuth = nil, &scopes }, true},
		"other address":        {func(c *config.UpstreamConfig) { c.URL = server() }, false},
		"other token endpoint": {func(c *config.UpstreamConfig) { c.OAuth = &other }, false},
	} {
		cfg := linked
		tc.change(&cfg)
		u := NewFromConfig(cfg, st, nil, nil)
		before := withToken.Load()
		resp, err := u.httpClientWithAuth().Get(cfg.URL)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		isLinked, err := u.Linked(t.Context())
		if sent := withToken.Load() > before; sent != tc.fits || isLinked != tc.fits || err != nil {
			t.Errorf("%s: token sent %t, linked %t, want %t, %v", name, sent, isLinked, tc.fits, err)
		}
	}
}

func TestOldTokensAreBoundOnce(t *testing.T) {
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	cfg := config.UpstreamConfig{Name: "earlier", URL: "https://a.invalid",
		OAuth: &config.UpstreamOAuthConfig{TokenURL: "t"}}
	if err := st.SaveUpstreamToken(t.Context(), &store.UpstreamToken{Upstream: cfg.Name, AccessToken: "a"}); err != nil {
		t.Fatal(err)
	}
	u := NewFromConfig(cfg, st, nil, nil)
	if ok, err := u.Linked(t.Context()); err != nil || !ok {
		t.Errorf("a token from before the update does not work: %v", err)
	}
	moved := cfg
	moved.URL = "https://b.invalid"
	for _, c := range []*config.UpstreamConfig{&cfg, &moved} { // the second start has another configuration
		if err := st.BindUpstreamTokens(t.Context(), map[string]string{c.Name: c.TokenServer()}); err != nil {
			t.Fatal(err)
		}
	}
	if ok, err := u.Linked(t.Context()); err != nil || !ok {
		t.Errorf("the token lost its server: %v", err)
	}
	if _, err := NewFromConfig(moved, st, nil, nil).storedToken(t.Context()); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("the token is used for another server: %v", err)
	}
}
