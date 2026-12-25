package upstream

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// TestPinnedRequestChecksTheLink changes the link while a call is under way:
// each request of the call reads the token again.
func TestPinnedRequestChecksTheLink(t *testing.T) {
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	var seen []string
	ts := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Header.Get("Authorization"))
	}))
	t.Cleanup(ts.Close)
	cfg := config.UpstreamConfig{Name: "named", URL: ts.URL, OAuth: &config.UpstreamOAuthConfig{
		AuthorizeURL: unusedAuthorize, TokenURL: ts.URL, ClientID: testClientID}}
	cfg = config.WithProviders([]config.UpstreamConfig{cfg}, []byte("k"))[0]
	u := NewFromConfig(cfg, st, nil, nil)
	link := func(token string) {
		t.Helper()
		if err := st.SaveUpstreamToken(t.Context(), &store.UpstreamToken{Upstream: cfg.Name,
			Server: cfg.TokenServer(), AccessToken: token}); err != nil {
			t.Fatal(err)
		}
	}
	link("first")
	first, err := u.Provider(t.Context())
	if err != nil || first == "" {
		t.Fatalf("provider %q, %v", first, err)
	}
	get := func(want bool, what string) {
		t.Helper()
		req, err := http.NewRequestWithContext(Pin(t.Context(), first), http.MethodGet, ts.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := u.httpClientWithAuth().Do(req)
		if err == nil {
			_ = resp.Body.Close()
		}
		if (err == nil) != want {
			t.Errorf("%s: %v, want sent %t", what, err, want)
		}
	}
	get(true, "the link of the call")
	link("second")
	get(false, "another link")
	if err := st.DeleteUpstreamToken(t.Context(), cfg.Name, ""); err != nil {
		t.Fatal(err)
	}
	get(false, "no link")
	if len(seen) != 1 || seen[0] != "Bearer first" {
		t.Errorf("sent %q", seen)
	}
}
