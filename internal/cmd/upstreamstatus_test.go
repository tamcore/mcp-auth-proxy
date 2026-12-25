package cmd

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// TestUpstreamStatusAsksOnlyLinkedServers runs the command with one stored
// token. Only a link of the command line for this server counts.
func TestUpstreamStatusAsksOnlyLinkedServers(t *testing.T) {
	const name, token = "linked", "at"
	srv := mcp.NewServer(&mcp.Implementation{Name: name, Version: "1"}, nil)
	handler := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true})
	var requests atomic.Int32
	var broken atomic.Bool
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if broken.Load() || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "refused", http.StatusInternalServerError)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	const authorize, exchange = "https://idp.invalid/a", "https://idp.invalid/t"
	p := newProgram(t, fmt.Sprintf("upstreams:\n  - {name: %s, url: %q, "+
		"oauth: {authorize_url: %q, token_url: %q, client_id: c}}\n", name, ts.URL, authorize, exchange))
	st := p.addUsers(t)
	alice, err := st.UserByName(t.Context(), "alice")
	if err != nil {
		t.Fatal(err)
	}
	current := (&config.UpstreamConfig{URL: ts.URL, OAuth: &config.UpstreamOAuthConfig{
		AuthorizeURL: authorize, TokenURL: exchange}}).TokenServer()
	const notChecked = "not checked: only linked accounts can use it"
	for _, tc := range []struct {
		what, user, server string
		broken             bool
		code               int
		want               string
	}{
		{"link of a user", alice.ID, current, false, 0, notChecked},
		{"server not known yet", "", "", false, 0, notChecked},
		{"unknown server", "", "unknown", false, 0, notChecked},
		{"another provider", "", strings.Repeat("0", 64), false, 0, notChecked},
		{"link that works", "", current, false, 0, "connected\ttools=0"},
		{"link that fails", "", current, true, 1, "ERROR: "},
	} {
		if err := st.SaveUpstreamToken(t.Context(), &store.UpstreamToken{Upstream: name, UserID: tc.user,
			Server: tc.server, AccessToken: token}); err != nil {
			t.Fatal(err)
		}
		requests.Store(0)
		broken.Store(tc.broken)
		code, stdout, stderr := p.run(t, "upstream", "status")
		if code != tc.code || !strings.HasPrefix(stdout, name+"\t"+tc.want) ||
			strings.Count(stderr, "1 of 1 upstreams failed") != tc.code {
			t.Errorf("%s: exit code %d, output %q, error %q", tc.what, code, stdout, stderr)
		}
		if asked := requests.Load() > 0; asked == (tc.want == notChecked) {
			t.Errorf("%s: server asked: %t", tc.what, asked)
		}
	}
}
