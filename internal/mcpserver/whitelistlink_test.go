package mcpserver

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// linkEnv is a ruleEnv whose server github needs a linked account. It keeps the
// tokens that reached the server.
type linkEnv struct {
	*ruleEnv
	server config.UpstreamConfig
	mu     sync.Mutex
	seen   map[string]bool
}

func newLinkEnv(t *testing.T) *linkEnv {
	t.Helper()
	e := &linkEnv{ruleEnv: newRuleEnv(t), seen: map[string]bool{}}
	target, err := url.Parse(e.url)
	if err != nil {
		t.Fatal(err)
	}
	proxy := httputil.NewSingleHostReverseProxy(target)
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		e.mu.Lock()
		e.seen[r.Header.Get("Authorization")] = true
		e.mu.Unlock()
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	tokens := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"access_token":"refreshed","refresh_token":"r2"}`)
	}))
	t.Cleanup(tokens.Close)
	e.restart(config.UpstreamConfig{Name: ghServer, URL: front.URL, OAuth: &config.UpstreamOAuthConfig{
		AuthorizeURL: "https://login.invalid/authorize", TokenURL: tokens.URL, ClientID: "c"}})
	return e
}

// restart forgets everything but the database and uses c as the configuration.
func (e *linkEnv) restart(c config.UpstreamConfig) {
	e.server = c
	e.use(c, "k")
	e.ForgetUser(annID)
	e.ForgetUser(benID)
}

// link is what a finished link of the user does.
func (e *linkEnv) link(user, token string, expires time.Time) {
	e.t.Helper()
	if err := e.store.SaveUpstreamToken(e.t.Context(), &store.UpstreamToken{Upstream: ghServer, UserID: user,
		Server: e.server.TokenServer(), AccessToken: token, RefreshToken: "r", ExpiresAt: &expires}); err != nil {
		e.t.Fatal(err)
	}
	e.ForgetUser(user)
}

func (e *linkEnv) reached(token string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.seen["Bearer "+token]
}

func TestWhitelistRuleEndsWithTheLinkedAccount(t *testing.T) {
	e := newLinkEnv(t)
	later := time.Now().Add(time.Hour)
	e.link(annID, "first", later)
	e.link(benID, "ben", later)
	e.allow(nil, ghSearch)
	bens := &store.ToolRule{ID: "r_ben", UserID: benID, AllKeys: true, CreatedAt: time.Now()}
	owner := benID
	bens.Tools = []store.ToolTarget{{Provider: e.providerOf(t.Context(), &store.Key{ID: probeKey, UserID: &owner},
		ghServer), Server: ghServer, Tool: ghSearch}}
	if err := e.store.SaveToolRule(t.Context(), bens, true); err != nil {
		t.Fatal(err)
	}
	e.want(e.client(chatKey), ghSearch, true)
	e.restart(e.server)
	e.want(e.client(chatKey), ghSearch, true)

	e.link(annID, "second", later) // same address and token endpoint
	e.want(e.client(chatKey), ghSearch, false)
	e.want(e.client(benRule), ghSearch, true)
	e.allow(nil, ghSearch) // a new decision, for this account
	e.want(e.client(chatKey), ghSearch, true)
	if err := e.store.DeleteUpstreamToken(t.Context(), ghServer, annID); err != nil {
		t.Fatal(err)
	}
	e.wantNoTarget()
	e.noSession(chatKey, benRule)
}

// wantNoTarget checks that no rule of ann can match.
func (e *linkEnv) wantNoTarget() {
	e.t.Helper()
	key, err := e.store.KeyByID(e.t.Context(), chatKey)
	if err != nil {
		e.t.Fatal(err)
	}
	if got := e.providerOf(e.t.Context(), key, ghServer); got != "" {
		e.t.Errorf("the server is %q", got)
	}
}

func TestWhitelistRuleSurvivesATokenRefresh(t *testing.T) {
	e := newLinkEnv(t)
	e.link(annID, "expired", time.Now().Add(-time.Minute))
	e.allow(nil, ghSearch)
	chat := e.client(chatKey)
	e.want(chat, ghSearch, true)
	if !e.reached("refreshed") || e.reached("expired") {
		t.Fatalf("tokens at the server: %v", e.seen)
	}
	e.want(chat, ghSearch, true)
	e.want(chat, ghWrite, false)
}

// TestWhitelistRuleEndsWithTheConfiguredCredential has two accounts at the same
// address. A second owner has an own server with a rule.
func TestWhitelistRuleEndsWithTheConfiguredCredential(t *testing.T) {
	e := newLinkEnv(t)
	server := func(credential string) config.UpstreamConfig {
		return config.UpstreamConfig{Name: ghServer, URL: e.server.URL,
			Headers: map[string]string{"Authorization": "Bearer " + credential, "X-Team": "a"}}
	}
	own := &store.UserUpstream{ID: "us_ben", UserID: benID, Name: ghServer, URL: e.url, CreatedAt: time.Now()}
	if err := e.store.CreateUserUpstream(t.Context(), own); err != nil {
		t.Fatal(err)
	}
	e.restart(server("first"))
	e.allow([]string{chatKey}, ghSearch)
	ownServer := own.Config()
	if err := e.store.SaveToolRule(t.Context(), &store.ToolRule{ID: "r_ben", UserID: benID, AllKeys: true,
		CreatedAt: time.Now(), Tools: []store.ToolTarget{{Provider: ownServer.Provider(), Server: ghServer,
			Tool: ghSearch}}}, true); err != nil {
		t.Fatal(err)
	}
	e.want(e.client(chatKey), ghSearch, true)
	e.want(e.client(codeKey), ghSearch, false)
	pending, err := e.store.PendingChallenge(t.Context(), codeKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e.restart(server("first"))
	e.want(e.client(chatKey), ghSearch, true)

	e.use(server("first"), "another sign.secret")
	e.ForgetUser(annID)
	e.want(e.client(chatKey), ghSearch, false)
	e.want(e.client(benRule), ghSearch, true)

	e.restart(server("second"))
	e.want(e.client(chatKey), ghSearch, false)
	e.want(e.client(benRule), ghSearch, true)
	key, err := e.store.KeyByID(t.Context(), codeKey)
	if err != nil {
		t.Fatal(err)
	}
	if now := e.providerOf(t.Context(), key, ghServer); now == pending.Provider || pending.Provider == "" {
		t.Errorf("the open request is for %q, the server is %q", pending.Provider, now)
	}
	e.allow([]string{chatKey}, ghSearch)
	e.want(e.client(chatKey), ghSearch, true)
	if !e.reached("first") || !e.reached("second") || strings.Contains(e.logs.String(), "Bearer") {
		t.Errorf("credentials at the server: %v", e.seen)
	}
}

func TestWhitelistRuleNeedsTheSameIssuer(t *testing.T) {
	e := newLinkEnv(t)
	e.link(annID, "first", time.Now().Add(time.Hour))
	e.allow(nil, ghSearch)
	e.want(e.client(chatKey), ghSearch, true)
	changed, oauth := e.server, *e.server.OAuth
	oauth.Issuer = "https://login.invalid/tenant"
	changed.OAuth = &oauth
	e.restart(changed)
	e.wantNoTarget() // the old token is not for this issuer
	e.link(annID, "tenant", time.Now().Add(time.Hour))
	e.want(e.client(chatKey), ghSearch, false)
}

// TestWhitelistedCallNeverUsesALaterLink links another account after the rule
// matched and before the call is sent.
func TestWhitelistedCallNeverUsesALaterLink(t *testing.T) {
	e := newLinkEnv(t)
	later := time.Now().Add(time.Hour)
	e.link(annID, "first", later)
	key, err := e.store.KeyByID(t.Context(), chatKey)
	if err != nil {
		t.Fatal(err)
	}
	pinned := e.providerOf(t.Context(), key, ghServer)
	if _, err := e.forward(t.Context(), key, ghServer, ghSearch, pinned, nil); err != nil {
		t.Fatal(err)
	}
	e.link(annID, "second", later)
	if _, err := e.forward(t.Context(), key, ghServer, ghSearch, pinned, nil); !errors.Is(err, errProviderChanged) {
		t.Errorf("the call went to the new link: %v", err)
	}
	if e.reached("second") {
		t.Error("the server got the token of the new link")
	}
}
