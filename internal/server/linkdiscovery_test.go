package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/webui"
)

const linkedUp = "mail"

// linkedUpstream lists one tool named after the bearer token, so a list shows
// which link it came from, and counts requests per token.
type linkedUpstream struct {
	mu   sync.Mutex
	hits map[string]int
}

func (l *linkedUpstream) count(token string) int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.hits[token]
}

func (l *linkedUpstream) serve(t *testing.T) string {
	t.Helper()
	h := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		srv := mcp.NewServer(&mcp.Implementation{Name: linkedUp, Version: "1"}, nil)
		name := "check_" + strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		srv.AddTool(&mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}},
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{}, nil
			})
		return srv
	}, &mcp.StreamableHTTPOptions{Stateless: true})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if token == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		l.mu.Lock()
		l.hits[token]++
		l.mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	return ts.URL
}

type linkEnv struct {
	t    *testing.T
	srv  *Server
	base string
	up   *linkedUpstream
	keys int
}

func newLinkEnv(t *testing.T) *linkEnv {
	t.Helper()
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = fmt.Fprintf(w, `{"access_token":%q}`, r.FormValue("code")) // the code picks the token
	}))
	t.Cleanup(idp.Close)
	up := &linkedUpstream{hits: map[string]int{}}
	upURL := up.serve(t)
	srv := newTestSrvLogged(t, nil, func(c *config.Config) {
		c.Upstreams = []config.UpstreamConfig{{Name: linkedUp, URL: upURL, OAuth: &config.UpstreamOAuthConfig{
			AuthorizeURL: idp.URL + "/authorize", TokenURL: idp.URL + "/token", ClientID: "c"}}}
	})
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)
	return &linkEnv{t: t, srv: srv, base: ts.URL, up: up}
}

// user creates a user and returns a logged-in browser client.
func (e *linkEnv) user(name string) (*http.Client, string) {
	e.t.Helper()
	u := &store.User{ID: "u_" + name, Username: name, CreatedAt: time.Now().UTC()}
	if err := e.srv.webuiStore().CreateUser(e.t.Context(), u); err != nil {
		e.t.Fatal(err)
	}
	cookie := &http.Cookie{Name: webui.SessionCookie, Value: e.srv.webui.Sessions().Issue(name)}
	return &http.Client{
		Transport: cookieTransport{cookie},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, u.ID
}

type cookieTransport struct{ cookie *http.Cookie }

func (c cookieTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.AddCookie(c.cookie)
	return http.DefaultTransport.RoundTrip(r)
}

func (e *linkEnv) key(userID string) string {
	e.t.Helper()
	e.keys++
	token := fmt.Sprintf("mak_%064d", e.keys)
	k := &store.Key{ID: fmt.Sprintf("k_%d", e.keys), Kind: store.KeyKindStatic, Label: "k",
		SecretHash: store.HashSecret(token), Upstreams: []string{linkedUp}, CreatedAt: time.Now().UTC(), UserID: &userID}
	if err := e.srv.webuiStore().CreateKey(e.t.Context(), k); err != nil {
		e.t.Fatal(err)
	}
	return token
}

func (e *linkEnv) post(c *http.Client, path string) *http.Response {
	e.t.Helper()
	resp, err := c.PostForm(e.base+path, url.Values{"name": {linkedUp}})
	if err != nil {
		e.t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		e.t.Fatalf("%s: status %d", path, resp.StatusCode)
	}
	return resp
}

func (e *linkEnv) link(c *http.Client, token string) {
	e.t.Helper()
	authz, err := e.post(c, "/portal/upstream/link").Location()
	if err != nil {
		e.t.Fatal(err)
	}
	q := url.Values{"state": {authz.Query().Get("state")}, "code": {token}}
	resp, err := c.Get(e.base + "/portal/upstream/callback?" + q.Encode())
	if err != nil {
		e.t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther {
		e.t.Fatalf("callback: status %d", resp.StatusCode)
	}
}

// clientTools lists the proxied tools that an MCP client sees with the key.
func (e *linkEnv) clientTools(token string) []string {
	e.t.Helper()
	c := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "0"}, nil)
	sess, err := c.Connect(e.t.Context(), &mcp.StreamableClientTransport{Endpoint: e.base + "/mcp/" + token}, nil)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = sess.Close() }()
	var out []string
	for tool, err := range sess.Tools(e.t.Context(), nil) {
		if err != nil {
			e.t.Fatal(err)
		}
		if name, ok := strings.CutPrefix(tool.Name, linkedUp+"__"); ok {
			out = append(out, name)
		}
	}
	return out
}

// portalTools lists the tools the portal dialog shows, nil when not linked.
func (e *linkEnv) portalTools(c *http.Client) []string {
	e.t.Helper()
	resp, err := c.Get(e.base + "/portal/upstream/tools?name=" + linkedUp)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		Tools []struct{ Name string }
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		e.t.Fatal(err)
	}
	out := make([]string, 0, len(body.Tools))
	for _, tool := range body.Tools {
		out = append(out, tool.Name)
	}
	return out
}

func TestLinkChangesReachWarmAndFreshKeysAtOnce(t *testing.T) {
	e := newLinkEnv(t)
	alice, aliceID := e.user("alice")
	bob, bobID := e.user("bob")
	e.link(bob, "bob1")
	bobKey, warm := e.key(bobID), e.key(aliceID)
	if got := e.clientTools(bobKey); !slices.Equal(got, []string{"check_bob1"}) {
		t.Fatalf("bob: %v", got)
	}
	bobHits := e.up.count("bob1")

	for _, step := range []struct {
		name   string
		change func()
		want   []string
	}{
		{"before the link", func() {}, nil},
		{"after the link", func() { e.link(alice, "alice1") }, []string{"check_alice1"}},
		{"after a replacement", func() { e.link(alice, "alice2") }, []string{"check_alice2"}},
		{"after the unlink", func() { e.post(alice, "/portal/upstream/unlink") }, nil},
		{"after a new link", func() { e.link(alice, "alice3") }, []string{"check_alice3"}},
	} {
		step.change()
		for name, got := range map[string][]string{
			"portal": e.portalTools(alice), "warm key": e.clientTools(warm), "fresh key": e.clientTools(e.key(aliceID)),
		} {
			if !slices.Equal(got, step.want) {
				t.Errorf("%s, %s: tools %v, want %v", step.name, name, got, step.want)
			}
		}
	}

	if got := e.clientTools(bobKey); !slices.Equal(got, []string{"check_bob1"}) {
		t.Fatalf("bob after alice's changes: %v", got)
	}
	if hits := e.up.count("bob1"); hits != bobHits {
		t.Fatalf("alice's changes made bob's connection reload: %d requests, before %d", hits, bobHits)
	}
}
