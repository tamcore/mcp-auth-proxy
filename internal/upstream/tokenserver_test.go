package upstream

import (
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// countingServer answers like a token endpoint and counts the requests that have
// a token.
func countingServer(t *testing.T, withToken *atomic.Int32) string {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			withToken.Add(1)
		}
		_, _ = io.WriteString(w, `{"access_token":"issued","refresh_token":"r"}`)
	}))
	t.Cleanup(ts.Close)
	return ts.URL
}

func TestTokenIsNotSentToAnotherServer(t *testing.T) {
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var withToken atomic.Int32
	server := func() string { return countingServer(t, &withToken) }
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
	issuer := func(authorize, name string) func(*config.UpstreamConfig) {
		return func(c *config.UpstreamConfig) {
			o := *linked.OAuth
			o.AuthorizeURL, o.Issuer = authorize, name
			c.OAuth = &o
		}
	}
	for name, tc := range map[string]struct {
		change func(c *config.UpstreamConfig)
		fits   bool
	}{
		"same issuer, explicit": {issuer(unusedAuthorize, unusedOrigin), true},
		"issuer of a tenant":    {issuer(unusedAuthorize, unusedOrigin+"/tenant"), false},
		"other implied issuer":  {issuer("https://login.invalid/authorize", ""), false},
		"unchanged":             {func(*config.UpstreamConfig) {}, true},
		"other header, scopes":  {func(c *config.UpstreamConfig) { c.Headers, c.OAuth = nil, &scopes }, true},
		"other address":         {func(c *config.UpstreamConfig) { c.URL = server() }, false},
		"other token endpoint":  {func(c *config.UpstreamConfig) { c.OAuth = &other }, false},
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

// legacyTokens is a database with tokens from before the update, for the command
// line and for a user, and servers that count what reaches them.
type legacyTokens struct {
	st                   *store.Store
	client               *http.Client
	mcpURL, tokenURL     string
	withToken, exchanges atomic.Int32
}

const legacyOwner = "u_ann"

func newLegacyTokens(t *testing.T, names ...string) *legacyTokens {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	l := &legacyTokens{st: st}
	mcpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			l.withToken.Add(1)
		}
		w.WriteHeader(http.StatusUnauthorized) // asks for a refresh
	}))
	t.Cleanup(mcpSrv.Close)
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		l.exchanges.Add(1)
		_, _ = io.WriteString(w, `{"access_token":"issued","refresh_token":"r"}`)
	}))
	t.Cleanup(tokenSrv.Close)
	l.client, l.mcpURL, l.tokenURL = tokenSrv.Client(), mcpSrv.URL, tokenSrv.URL
	if err := st.CreateUser(t.Context(), &store.User{ID: legacyOwner, Username: "ann"}); err != nil {
		t.Fatal(err)
	}
	for _, name := range names {
		for _, user := range []string{"", legacyOwner} {
			if err := st.SaveUpstreamToken(t.Context(), &store.UpstreamToken{Upstream: name, UserID: user,
				AccessToken: "legacy", RefreshToken: "legacy"}); err != nil {
				t.Fatal(err)
			}
		}
	}
	return l
}

func (l *legacyTokens) upstream(name, user string) *Upstream {
	cfg := config.UpstreamConfig{Name: name, URL: l.mcpURL, OAuth: &config.UpstreamOAuthConfig{
		AuthorizeURL: unusedAuthorize, TokenURL: l.tokenURL, ClientID: testClientID}}
	return NewFromConfig(cfg, l.st, l.client, nil).WithOwner(user)
}

// start is a start of serve with these upstreams.
func (l *legacyTokens) start(t *testing.T, names ...string) {
	t.Helper()
	servers := map[string]string{}
	for _, name := range names {
		servers[name] = l.upstream(name, "").cfg.TokenServer()
	}
	if err := l.st.BindUpstreamTokens(t.Context(), servers); err != nil {
		t.Fatal(err)
	}
}

func wantLinked(t *testing.T, u *Upstream, want bool) {
	t.Helper()
	if ok, err := u.Linked(t.Context()); err != nil || ok != want {
		t.Errorf("%s of %q is linked: %t, %v, want %t", u.cfg.Name, u.owner, ok, err, want)
	}
}

// TestOldTokensAreBoundAtTheFirstStart has one upstream that stays, and one that
// is missing at the first start and comes back later.
func TestOldTokensAreBoundAtTheFirstStart(t *testing.T) {
	const stays, returns = "stays", "returns"
	l := newLegacyTokens(t, stays, returns)
	wantLinked(t, l.upstream(stays, ""), false) // its server is not known yet
	for _, configured := range [][]string{{stays}, {stays, returns}} {
		l.start(t, configured...)
		for _, user := range []string{"", legacyOwner} {
			wantLinked(t, l.upstream(stays, user), true)
			u := l.upstream(returns, user)
			wantLinked(t, u, false)
			if resp, err := u.httpClientWithAuth().Get(l.mcpURL); err == nil {
				_ = resp.Body.Close()
			}
		}
	}
	if l.withToken.Load() != 0 || l.exchanges.Load() != 0 {
		t.Errorf("%d requests with an old token, %d exchanges", l.withToken.Load(), l.exchanges.Load())
	}
	if err := l.upstream(returns, legacyOwner).FinishLink(t.Context(), &AuthRequest{}, "code"); err != nil {
		t.Fatal(err)
	}
	wantLinked(t, l.upstream(returns, legacyOwner), true)
	wantLinked(t, l.upstream(returns, ""), false) // each owner links again
}
