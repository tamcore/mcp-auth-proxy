package mcpserver

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const wikiServer, bothKey, soloKey = "wiki", "k_both", "k_solo"

// twoServers has the servers github and wiki, two keys of ann with both, and the
// notifier of their requests.
type twoServers struct {
	*ruleEnv
	hub, wiki string
}

func newTwoServers(t *testing.T) *twoServers {
	t.Helper()
	e := &twoServers{ruleEnv: newRuleEnv(t), hub: githubUpstream(t), wiki: githubUpstream(t)}
	e.serve(config.UpstreamConfig{Name: ghServer, URL: e.hub}, config.UpstreamConfig{Name: wikiServer, URL: e.wiki})
	for _, id := range []string{bothKey, soloKey} {
		owner := annID
		if err := e.store.CreateKey(t.Context(), &store.Key{ID: id, Kind: store.KeyKindStatic, Label: id, SecretHash: id,
			Upstreams: []string{ghServer, wikiServer}, CreatedAt: time.Now().UTC(), UserID: &owner}); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *twoServers) serve(ups ...config.UpstreamConfig) {
	e.pool = upstream.NewPool(identified(ups...), e.store, nil, e.logger)
	e.ForgetUser(annID)
}

// call returns whether the call ran, and the text of the answer.
func (e *twoServers) call(sess *mcp.ClientSession, server, tool string) (bool, string) {
	e.t.Helper()
	got, _ := callText(e.t, sess, server+NamespaceSep+tool, map[string]any{"q": "x"})
	return got == "ran "+tool, got
}

func (e *twoServers) wantRuns(what string, sess *mcp.ClientSession, server, tool string, want bool) string {
	e.t.Helper()
	ran, got := e.call(sess, server, tool)
	if ran != want {
		e.t.Errorf("%s: %s on %s ran %t: %q", what, tool, server, ran, got)
	}
	return got
}

func (e *twoServers) auth(sess *mcp.ClientSession, code string) string {
	e.t.Helper()
	got, _ := callText(e.t, sess, AuthToolName, map[string]any{otpArg: code})
	return got
}

func TestCodeAuthorizesOneServerOfTheKey(t *testing.T) {
	e := newTwoServers(t)
	both, other := e.client(bothKey), e.client(soloKey)
	e.wantRuns("before", both, ghServer, ghSearch, false)
	first := e.ntf.last()
	if got := e.wantRuns("while github is open", both, wikiServer, ghSearch, false); len(e.ntf.calls) != 1 ||
		!strings.Contains(got, `request for the server "github" is still open`) {
		t.Errorf("%d notifications, %q", len(e.ntf.calls), got)
	}
	if got := e.auth(both, first.PendingOTP); !strings.Contains(got, `covers the server "github" only`) {
		t.Fatalf("auth: %q", got)
	}
	e.wantRuns("github approved", both, ghServer, ghSearch, true)
	e.wantRuns("github approved", both, ghServer, ghWrite, true)
	e.wantRuns("github approved", both, wikiServer, ghSearch, false)
	e.wantRuns("another key", other, ghServer, ghSearch, false)
	second := e.ntf.last()
	for _, ch := range e.ntf.calls {
		if ch.KeyID == bothKey && ch.Server == wikiServer {
			second = ch
		}
	}
	if second.Server != wikiServer {
		t.Fatal("wiki got no request of its own")
	}
	if got := e.auth(both, second.PendingOTP); !strings.Contains(got, `covers the server "wiki" only`) {
		t.Fatalf("auth for wiki: %q", got)
	}
	e.wantRuns("both approved", both, wikiServer, ghWrite, true)

	hub := store.Scope{Server: ghServer, Provider: first.Provider}
	if err := e.store.EndSession(t.Context(), bothKey, hub); err != nil {
		t.Fatal(err)
	}
	e.wantRuns("github ended", both, ghServer, ghSearch, false) // on the open connection
	e.wantRuns("github ended", both, wikiServer, ghSearch, true)
}

func (e *twoServers) authorize(key, server string) {
	e.t.Helper()
	k, err := e.store.KeyByID(e.t.Context(), key)
	if err != nil {
		e.t.Fatal(err)
	}
	scope := store.Scope{Server: server, Provider: e.providerOf(e.t.Context(), k, server)}
	if _, err := e.gate.Authorize(e.t.Context(), k, scope, time.Time{}, false); err != nil {
		e.t.Fatal(err)
	}
}

func TestServerSessionNeverPassesToAReplacement(t *testing.T) {
	e := newTwoServers(t)
	e.authorize(bothKey, ghServer)
	e.wantRuns("authorized", e.client(bothKey), ghServer, ghSearch, true)
	e.serve(config.UpstreamConfig{Name: ghServer, URL: e.hub}, config.UpstreamConfig{Name: wikiServer, URL: e.wiki})
	e.wantRuns("after a restart", e.client(bothKey), ghServer, ghSearch, true)
	e.serve(config.UpstreamConfig{Name: ghServer, URL: e.wiki}, config.UpstreamConfig{Name: wikiServer, URL: e.hub})
	e.wantRuns("another address", e.client(bothKey), ghServer, ghSearch, false)

	e.serve(config.UpstreamConfig{Name: ghServer, URL: e.hub}, config.UpstreamConfig{Name: wikiServer, URL: e.wiki})
	own := &store.UserUpstream{ID: ownUpstreamID, UserID: annID, Name: ghServer, URL: e.hub, CreatedAt: time.Now()}
	if err := e.store.CreateUserUpstream(t.Context(), own); err != nil {
		t.Fatal(err)
	}
	e.ForgetUser(annID)
	e.wantRuns("own server of the same name", e.client(bothKey), ghServer, ghSearch, false)
	if err := e.store.DeleteUserUpstream(t.Context(), annID, own.ID); err != nil {
		t.Fatal(err)
	}
	e.ForgetUser(annID)
	e.wantRuns("the first server again", e.client(bothKey), ghServer, ghSearch, true)
	if err := e.store.UpdateKeyUpstreams(t.Context(), bothKey, annID, []string{wikiServer}); err != nil {
		t.Fatal(err)
	}
	if err := e.store.UpdateKeyUpstreams(t.Context(), bothKey, annID, []string{ghServer, wikiServer}); err != nil {
		t.Fatal(err)
	}
	e.wantRuns("server removed and added", e.client(bothKey), ghServer, ghSearch, false)
}

func TestServerSessionEndsWithTheLink(t *testing.T) {
	e := newLinkEnv(t)
	later := time.Now().Add(time.Hour)
	e.link(annID, "first", later)
	two := &twoServers{ruleEnv: e.ruleEnv}
	two.authorize(chatKey, ghServer)
	e.want(e.client(chatKey), ghSearch, true)
	e.link(annID, "second", later)
	chat := e.client(chatKey)
	e.want(chat, ghSearch, false)
	pending := e.ntf.last()
	e.link(annID, "third", later) // while the request is open
	if got := two.auth(chat, pending.PendingOTP); !strings.Contains(got, "server of this request changed") {
		t.Errorf("auth after another link: %q", got)
	}
	e.want(e.client(chatKey), ghSearch, false)
	if err := e.store.DeleteUpstreamToken(t.Context(), ghServer, annID); err != nil {
		t.Fatal(err)
	}
	key, err := e.store.KeyByID(t.Context(), chatKey)
	if err != nil {
		t.Fatal(err)
	}
	sent := len(e.ntf.calls)
	res, err := e.callProxied(t.Context(), key, ghServer, ghSearch, toolselect.Call{})
	if err != nil || !res.IsError || len(e.ntf.calls) != sent ||
		!strings.Contains(res.Content[0].(*mcp.TextContent).Text, "not available for this key") {
		t.Errorf("without a link: %+v, %v, %d requests", res, err, len(e.ntf.calls)-sent)
	}
}

// TestSimultaneousCallsToTwoServers blocks calls to both at once: one gets the
// request, and its code covers only its own server.
func TestSimultaneousCallsToTwoServers(t *testing.T) {
	for range 5 {
		e := newTwoServers(t)
		sessions := map[string]*mcp.ClientSession{ghServer: e.client(bothKey), wikiServer: e.client(bothKey)}
		var wg sync.WaitGroup
		for server, sess := range sessions {
			for range 3 {
				wg.Go(func() {
					_, _ = sess.CallTool(t.Context(), &mcp.CallToolParams{Name: server + NamespaceSep + ghSearch})
				})
			}
		}
		wg.Wait()
		if len(e.ntf.calls) != 1 {
			t.Fatalf("%d requests", len(e.ntf.calls))
		}
		ch := e.ntf.last()
		e.auth(sessions[ghServer], ch.PendingOTP)
		for server, sess := range sessions {
			e.wantRuns("after the code for "+ch.Server, sess, server, ghSearch, server == ch.Server)
		}
	}
}

// TestSessionBetweenTheChecks grants a session after the first check of a call.
func TestSessionBetweenTheChecks(t *testing.T) {
	e := newTwoServers(t)
	key, err := e.store.KeyByID(t.Context(), bothKey)
	if err != nil {
		t.Fatal(err)
	}
	target := func(server string) store.ToolTarget {
		return store.ToolTarget{Provider: e.providerOf(t.Context(), key, server), Server: server, Tool: ghSearch}
	}
	e.authorize(bothKey, ghServer)
	if _, err := e.gate.Block(t.Context(), key, target(ghServer)); err != gate.ErrAuthorized {
		t.Errorf("the server of the session: %v", err)
	}
	msg, err := e.gate.Block(t.Context(), key, target(wikiServer))
	if err != nil || !strings.Contains(msg, codePrompt) {
		t.Errorf("the other server: %q, %v", msg, err)
	}
}
