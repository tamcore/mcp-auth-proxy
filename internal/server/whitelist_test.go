package server

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// whitelistServer has a key of ann with a rule for echo__echo.
func whitelistServer(t *testing.T) (*Server, *httptest.Server, *store.Key) {
	t.Helper()
	up := config.WithProviders([]config.UpstreamConfig{{Name: echoName, URL: echoUpstreamURL(t)}}, []byte("k"))[0]
	srv := newTestSrvLogged(t, nil, func(c *config.Config) { c.Upstreams = []config.UpstreamConfig{up} })
	now, owner := time.Now().UTC(), "u_ann"
	if err := srv.store.CreateUser(t.Context(), &store.User{ID: owner, Username: "ann", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	key := &store.Key{ID: "k_net", Kind: store.KeyKindStatic, Label: "cli", SecretHash: store.HashSecret(netToken),
		Upstreams: []string{echoName}, CreatedAt: now, UserID: &owner}
	if err := srv.store.CreateKey(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	rule := &store.ToolRule{ID: "r_1", UserID: owner, AllKeys: true, CreatedAt: now,
		Tools: []store.ToolTarget{{Provider: up.Provider(), Server: echoName, Tool: echoName}}}
	if err := srv.store.SaveToolRule(t.Context(), rule, true); err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return srv, ts, key
}

func TestWhitelistComesAfterEveryOtherCheck(t *testing.T) {
	srv, ts, key := whitelistServer(t)
	status := func() int {
		t.Helper()
		return statusOf(t, ts.URL+"/mcp/"+netToken)
	}
	if got := callEcho(t, ts, ""); got != pong {
		t.Fatalf("the rule does not allow the call: %q", got)
	}
	elsewhere := []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
	if err := srv.store.UpdateKeyNetworks(t.Context(), key, *key.UserID, elsewhere, nil); err != nil {
		t.Fatal(err)
	}
	if got := status(); got != http.StatusForbidden {
		t.Errorf("from a network that is not allowed: %d", got)
	}
	key.AllowedCIDRs = elsewhere
	if err := srv.store.UpdateKeyNetworks(t.Context(), key, *key.UserID, nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.SetUserDisabled(t.Context(), *key.UserID, true, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := status(); got != http.StatusUnauthorized {
		t.Errorf("with a disabled account: %d", got)
	}
	if err := srv.store.SetUserDisabled(t.Context(), *key.UserID, false, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := srv.store.RevokeKey(t.Context(), key.ID, time.Now()); err != nil {
		t.Fatal(err)
	}
	if got := status(); got != http.StatusUnauthorized {
		t.Errorf("with a revoked key: %d", got)
	}
}

func TestWhitelistFormsRefuseOtherOrigins(t *testing.T) {
	_, ts, _ := whitelistServer(t)
	for _, path := range []string{"/portal/whitelist", "/portal/whitelist/delete", "/portal/pending/c1/allow"} {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, ts.URL+path, strings.NewReader("id=r_1"))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Sec-Fetch-Site", "cross-site")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Errorf("%s: %d", path, resp.StatusCode)
		}
	}
}
