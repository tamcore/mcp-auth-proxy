package webui

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/egress"
	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

const (
	testAlice  = "alice"
	testBob    = "bob"
	userField  = "username"
	testEcho   = "echo"
	testClaude = "claude"
	testBobPw  = "bob-password-1"
	pwField    = "password"
)

func newTestUI(t *testing.T, mutate ...func(*config.Config)) (*store.Store, *httptest.Server) {
	t.Helper()
	st, ts, _ := newTestUIGate(t, mutate...)
	return st, ts
}

// newTestUIGate also returns the gate that backs the portal's pending card.
func newTestUIGate(t *testing.T, mutate ...func(*config.Config)) (*store.Store, *httptest.Server, *gate.Gate) {
	t.Helper()
	st, ts, g, _ := newTestWebUI(t, mutate...)
	return st, ts, g
}

// newTestWebUI also returns the WebUI for setting optional dependencies.
func newTestWebUI(t *testing.T, mutate ...func(*config.Config)) (*store.Store, *httptest.Server, *gate.Gate, *WebUI) {
	t.Helper()
	return newTestWebUIIn(t, t.TempDir(), mutate...)
}

// newTestWebUIIn uses the state in dir, so a second call acts as a restart.
func newTestWebUIIn(t *testing.T, dir string,
	mutate ...func(*config.Config)) (*store.Store, *httptest.Server, *gate.Gate, *WebUI) {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(dir, "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	return newTestWebUIWith(t, st, dir, mutate...)
}

func newTestWebUIWith(t testing.TB, st *store.Store, dir string,
	mutate ...func(*config.Config)) (*store.Store, *httptest.Server, *gate.Gate, *WebUI) {
	t.Helper()
	t.Cleanup(func() { _ = st.Close() })
	secret, err := store.EnsureSignSecret(dir)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{
		BaseURL:           "http://proxy.local",
		ListenAddr:        "127.0.0.1:0",
		StateDir:          dir,
		SessionTTL:        8 * time.Hour,
		ApprovalDurations: []time.Duration{90 * time.Second, 24 * time.Hour},
		Users:             []string{testAlice, testBob},
		Upstreams: []config.UpstreamConfig{
			{Name: testEcho, Command: []string{"true"}},
			{Name: "private", Command: []string{"true"}, Users: []string{testAlice}},
		},
		Audit: config.AuditConfig{Enabled: true, Retention: 720 * time.Hour},
		OAuth: config.OAuthConfig{TokenTTL: time.Hour, AuthorizeCodeTTL: 10 * time.Minute},
		// Test upstreams and ntfy fakes listen on loopback.
		EgressAllow: egress.Allow{Prefixes: []netip.Prefix{
			netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")}},
	}
	for _, f := range mutate {
		f(cfg)
	}
	cfg.Upstreams = config.WithProviders(cfg.Upstreams, []byte("k"))
	g := gate.New(gate.Options{Store: st, Digits: 5, Expiry: 3 * time.Minute, MaxAttempts: 3,
		ApprovalDurations: cfg.ApprovalDurations,
		RenotifyFloor:     30 * time.Second, DefaultTTL: 8 * time.Hour, BaseURL: cfg.BaseURL, SignSecret: secret})
	ui := New(st, cfg, secret, view.New(nil), g, nil)
	mux := http.NewServeMux()
	ui.Register(mux)
	ts := httptest.NewServer(mux)
	t.Cleanup(ts.Close)
	return st, ts, g, ui
}

// echoTool is a tool of the server echo. The gate of these tests does not check
// its identity.
func echoTool() store.ToolTarget {
	return store.ToolTarget{Provider: "config:echo", Server: testEcho, Tool: "echo"}
}

func echoScope() store.Scope { return store.Scope{Provider: echoTool().Provider, Server: testEcho} }

func seedUser(t *testing.T, st *store.Store, name, pw string) *store.User {
	t.Helper()
	hash, err := store.HashPassword(pw)
	if err != nil {
		t.Fatal(err)
	}
	u := &store.User{ID: "u_" + name, Username: name, PasswordHash: hash, CreatedAt: time.Now().UTC()}
	if err := st.CreateUser(context.Background(), u); err != nil {
		t.Fatal(err)
	}
	return u
}

func noRedirectClient() *http.Client {
	return &http.Client{CheckRedirect: func(req *http.Request, via []*http.Request) error {
		return http.ErrUseLastResponse
	}}
}

func login(t *testing.T, ts *httptest.Server, user, pw string) *http.Cookie {
	t.Helper()
	resp, err := noRedirectClient().PostForm(ts.URL+"/login", url.Values{userField: {user}, pwField: {pw}})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("login status %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookie {
			return c
		}
	}
	t.Fatal("no session cookie")
	return nil
}
