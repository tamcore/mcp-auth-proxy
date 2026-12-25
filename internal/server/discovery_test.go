package server

import (
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/auth"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/modelcontextprotocol/go-sdk/oauthex"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const discoveryClient = "registered"

// newDiscoveryServer has its real address as base_url, one account and one
// upstream with a tool.
func newDiscoveryServer(t *testing.T, clients ...config.ClientConfig) string {
	t.Helper()
	up := mcp.NewServer(&mcp.Implementation{Name: "up", Version: "1"}, nil)
	mcp.AddTool(up, &mcp.Tool{Name: "say"},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			t.Error("the upstream was called without a one-time code")
			return &mcp.CallToolResult{}, nil, nil
		})
	upstream := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return up },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(upstream.Close)
	ts := httptest.NewUnstartedServer(nil)
	base := "http://" + ts.Listener.Addr().String()
	srv := newTestSrvLogged(t, nil, func(c *config.Config) {
		c.BaseURL, c.OAuth.Clients = base, clients
		c.Upstreams = []config.UpstreamConfig{{Name: "up", URL: upstream.URL}}
	})
	hash, err := store.HashPassword("pw")
	if err != nil {
		t.Fatal(err)
	}
	user := &store.User{ID: "u_1", Username: "owner", PasswordHash: hash, CreatedAt: time.Now().UTC()}
	if err := srv.webuiStore().CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	ts.Config.Handler = srv.Handler()
	ts.Start()
	t.Cleanup(ts.Close)
	return base
}

func registered() config.ClientConfig {
	return config.ClientConfig{ClientID: discoveryClient, Name: "Client", RedirectURIs: []string{nextRedirect}}
}

// approve is the owner in a browser: it logs in, consents, and returns what the
// client gets with the redirect.
func approve(t *testing.T, base string) auth.AuthorizationCodeFetcher {
	browser := stepClient(t)
	return func(_ context.Context, args *auth.AuthorizationArgs) (*auth.AuthorizationResult, error) {
		resp, err := browser.PostForm(base+"/login", url.Values{"username": {"owner"}, "password": {"pw"}})
		location(t, resp, err)
		resp, err = browser.Get(args.URL)
		if err != nil {
			return nil, err
		}
		page, err := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if err != nil {
			return nil, err
		}
		form := url.Values{"decision": {"approve"}}
		hidden := regexp.MustCompile(`type="hidden" name="([^"]+)" value="([^"]*)"`)
		for _, m := range hidden.FindAllStringSubmatch(string(page), -1) {
			form.Set(m[1], html.UnescapeString(m[2]))
		}
		resp, err = browser.PostForm(base+"/oauth/consent", form)
		q := location(t, resp, err).Query()
		return &auth.AuthorizationResult{Code: q.Get("code"), State: q.Get("state"), Iss: q.Get("iss")}, nil
	}
}

func TestClientFindsTheOAuthServer(t *testing.T) {
	base := newDiscoveryServer(t, registered())
	handler, err := auth.NewAuthorizationCodeHandler(&auth.AuthorizationCodeHandlerConfig{
		PreregisteredClient: &oauthex.ClientCredentials{ClientID: discoveryClient},
		RedirectURL:         nextRedirect, AuthorizationCodeFetcher: approve(t, base)})
	if err != nil {
		t.Fatal(err)
	}
	client := mcp.NewClient(&mcp.Implementation{Name: "c", Version: "1"}, nil)
	sess, err := client.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: base + "/mcp",
		OAuthHandler: handler}, nil)
	if err != nil {
		t.Fatalf("a client that knows only the address and its ID: %v", err)
	}
	t.Cleanup(func() { _ = sess.Close() })
	res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: "up__say"})
	if err != nil || !res.IsError || !strings.Contains(res.Content[0].(*mcp.TextContent).Text, "one-time code") {
		t.Errorf("the call must need a one-time code: %+v, %v", res, err)
	}
}

func getJSON(t *testing.T, address string) (map[string]any, error) {
	t.Helper()
	resp, err := http.Get(address)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, errors.New(resp.Status)
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "*" {
		t.Errorf("%s cannot be read by a client in a browser", address)
	}
	doc := map[string]any{}
	return doc, json.NewDecoder(resp.Body).Decode(&doc)
}

func TestMetadataNamesThePublicAddress(t *testing.T) {
	base := newDiscoveryServer(t, registered())
	const wellKnown = "/.well-known/oauth-"
	for _, path := range []string{"protected-resource", "protected-resource/mcp"} {
		doc, err := getJSON(t, base+wellKnown+path)
		if err != nil {
			t.Fatal(err)
		}
		servers, _ := doc["authorization_servers"].([]any)
		if doc["resource"] != base+"/mcp" || !slices.Equal(servers, []any{base}) {
			t.Errorf("%s: %v", path, doc)
		}
	}
	doc, err := getJSON(t, base+wellKnown+"authorization-server")
	if err != nil {
		t.Fatal(err)
	}
	methods, _ := doc["code_challenge_methods_supported"].([]any)
	if doc["issuer"] != base || !slices.Equal(methods, []any{"S256"}) {
		t.Errorf("authorization server: %v", doc)
	}
	resp, err := http.Get(base + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	want := `resource_metadata="` + base + wellKnown + `protected-resource/mcp"`
	got := resp.Header.Get("WWW-Authenticate")
	if resp.StatusCode != http.StatusUnauthorized || !strings.Contains(got, want) {
		t.Errorf("status %d with %q, want %s", resp.StatusCode, got, want)
	}
}

func TestNoDiscoveryWithoutRegisteredClients(t *testing.T) {
	base := newDiscoveryServer(t)
	if _, err := getJSON(t, base+"/.well-known/oauth-authorization-server"); err == nil {
		t.Error("the metadata offers a flow that nobody can use")
	}
	resp, err := http.Get(base + "/mcp")
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := resp.Header.Get("WWW-Authenticate"); got == "" || strings.Contains(got, "resource_metadata") {
		t.Errorf("WWW-Authenticate: %q", got)
	}
}
