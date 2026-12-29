package mcpserver

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const (
	ghServer             = "github"
	ghSearch, ghWrite    = "search_repositories", "issue_write"
	chatKey, codeKey     = "k_chat", "k_code"
	cursorKey, benRule   = "k_cursor", "k_ben"
	digestID, codePrompt = "r_digest", "requires a one-time code"
	argMark              = "argument-mark"
	probeKey             = "probe"
)

func digestTools() []string { return []string{ghSearch, "list_issues", "list_pull_requests"} }

func githubUpstream(t *testing.T) string {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: ghServer, Version: "1"}, nil)
	for _, name := range append(digestTools(), ghWrite) {
		mcp.AddTool(srv, &mcp.Tool{Name: name}, func(context.Context, *mcp.CallToolRequest, struct {
			Q string `json:"q"`
		}) (*mcp.CallToolResult, any, error) {
			return textResult("ran " + name), nil, nil
		})
	}
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)
	return ts.URL
}

type ruleEnv struct {
	*Proxy
	t    *testing.T
	url  string
	ntf  *fakeNotifier
	logs *bytes.Buffer
}

// newRuleEnv has the server github, three keys of ann with the same label, one
// of them from OAuth, and one of ben. Nobody has a session.
func newRuleEnv(t *testing.T) *ruleEnv {
	t.Helper()
	return newRuleEnvAt(t, githubUpstream(t))
}

func newRuleEnvAt(t *testing.T, url string) *ruleEnv {
	t.Helper()
	p, ntf, _ := newTestProxy(t, "")
	e := &ruleEnv{Proxy: p, t: t, url: url, ntf: ntf, logs: &bytes.Buffer{}}
	p.logger = slog.New(slog.NewTextHandler(e.logs, nil))
	p.auditEnabled = false // its log line has the arguments
	p.gate = gate.New(gate.Options{Store: p.store, Digits: 5, Expiry: 3 * time.Minute, MaxAttempts: 3,
		RenotifyFloor: 30 * time.Second, DefaultTTL: time.Hour, SignSecret: []byte("s"), Notifier: ntf})
	p.gate.SetProviders(p.ProviderOf)
	e.configure(e.url)
	for _, id := range []string{annID, benID} {
		if err := p.store.CreateUser(t.Context(), &store.User{ID: id, Username: id,
			CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	for id, owner := range map[string]string{chatKey: annID, codeKey: annID, cursorKey: annID, benRule: benID} {
		k := &store.Key{ID: id, Kind: store.KeyKindStatic, Label: "client", SecretHash: id,
			Upstreams: []string{ghServer}, CreatedAt: time.Now().UTC(), UserID: &owner}
		if id == chatKey {
			k.Kind = store.KeyKindOAuth
		}
		if err := p.store.CreateKey(t.Context(), k); err != nil {
			t.Fatal(err)
		}
	}
	return e
}

func (e *ruleEnv) configure(url string) {
	e.use(config.UpstreamConfig{Name: ghServer, URL: url}, "k")
}

// use makes c the only server, like a start of serve with this sign.secret.
func (e *ruleEnv) use(c config.UpstreamConfig, key string) {
	e.pool = upstream.NewPool(config.WithProviders([]config.UpstreamConfig{c}, []byte(key)), e.store, nil, e.logger)
}

// allow saves a rule of ann for the server that is reached now; nil keys means all.
func (e *ruleEnv) allow(keys []string, tools ...string) {
	e.t.Helper()
	owner := annID
	probe := &store.Key{ID: probeKey, UserID: &owner}
	r := &store.ToolRule{ID: digestID, UserID: owner, KeyIDs: keys, AllKeys: keys == nil, CreatedAt: time.Now()}
	for _, tool := range tools {
		r.Tools = append(r.Tools, store.ToolTarget{Provider: e.providerOf(e.t.Context(), probe, ghServer),
			Server: ghServer, Tool: tool})
	}
	e.saveDigest(r)
}

func (e *ruleEnv) saveDigest(r *store.ToolRule) {
	e.t.Helper()
	rules, err := e.store.ListToolRules(e.t.Context(), r.UserID)
	if err != nil {
		e.t.Fatal(err)
	}
	if len(rules) != 0 {
		r.Revision = rules[0].Revision
	}
	if err := e.store.SaveToolRule(e.t.Context(), r, len(rules) == 0); err != nil {
		e.t.Fatal(err)
	}
}

func (e *ruleEnv) client(keyID string) *mcp.ClientSession {
	e.t.Helper()
	key, err := e.store.KeyByID(e.t.Context(), keyID)
	if err != nil {
		e.t.Fatal(err)
	}
	srv, err := e.ServerFor(e.t.Context(), key)
	if err != nil {
		e.t.Fatal(err)
	}
	return connectClient(e.t, srv)
}

func (e *ruleEnv) want(sess *mcp.ClientSession, tool string, runs bool) {
	e.t.Helper()
	got, _ := callText(e.t, sess, ghServer+NamespaceSep+tool, map[string]any{"q": argMark})
	if runs && got != "ran "+tool || !runs && !strings.Contains(got, codePrompt) {
		e.t.Errorf("%s, runs %v: %q", tool, runs, got)
	}
}

func (e *ruleEnv) noSession(keys ...string) {
	e.t.Helper()
	for _, key := range keys {
		if _, err := e.store.SessionFor(e.t.Context(), key, store.Scope{}, time.Now()); !errors.Is(err, store.ErrNotFound) {
			e.t.Errorf("%s has a session: %v", key, err)
		}
	}
}

func TestWhitelistedClientsRunTheDigestUnattended(t *testing.T) {
	e := newRuleEnv(t)
	e.allow([]string{chatKey, codeKey}, digestTools()...)
	chat, code := e.client(chatKey), e.client(codeKey)
	for range 2 {
		for _, tool := range digestTools() {
			e.want(chat, tool, true)
			e.want(code, tool, true)
		}
	}
	if len(e.ntf.calls) != 0 {
		t.Errorf("%d notifications for allowed calls", len(e.ntf.calls))
	}
	if logs := e.logs.String(); !strings.Contains(logs, "gate skipped: tool whitelist") ||
		!strings.Contains(logs, "rule="+digestID) || strings.Contains(logs, argMark) {
		t.Errorf("log: %s", logs)
	}

	e.want(chat, ghWrite, false)
	e.want(e.client(cursorKey), ghSearch, false)
	e.want(e.client(benRule), ghSearch, false)
	before, err := e.store.PendingChallenge(t.Context(), chatKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e.want(chat, ghSearch, true)
	after, err := e.store.PendingChallenge(t.Context(), chatKey, time.Now())
	if err != nil || *after != *before || after.ToolName != ghServer+NamespaceSep+ghWrite {
		t.Errorf("the open request changed: %+v, %v, before %+v", after, err, before)
	}
	e.noSession(chatKey, codeKey, cursorKey, benRule)
}

func TestWhitelistMatchLeavesASessionAsItIs(t *testing.T) {
	e := newRuleEnv(t)
	e.allow(nil, ghSearch)
	key, err := e.store.KeyByID(t.Context(), chatKey)
	if err != nil {
		t.Fatal(err)
	}
	end, err := e.gate.Authorize(t.Context(), key, store.AllServers(), time.Time{}, false)
	if err != nil {
		t.Fatal(err)
	}
	chat := e.client(chatKey)
	e.want(chat, ghSearch, true)
	e.want(chat, ghWrite, true) // the session covers the whole key
	sess, err := e.store.SessionFor(t.Context(), chatKey, store.Scope{}, time.Now())
	if err != nil || !sess.ExpiresAt.Equal(end.Expires) {
		t.Errorf("session %+v, %v, want end %v", sess, err, end)
	}
}

func TestWhitelistChangesApplyToAnOpenConnection(t *testing.T) {
	e := newRuleEnv(t)
	chat := e.client(chatKey)
	e.want(chat, ghSearch, false)
	e.allow([]string{chatKey}, ghSearch)
	e.want(chat, ghSearch, true)
	e.allow([]string{chatKey}, "list_issues")
	e.want(chat, ghSearch, false)
	e.want(chat, "list_issues", true)
	if err := e.store.UpdateKeyUpstreams(t.Context(), chatKey, annID, []string{}); err != nil {
		t.Fatal(err)
	}
	e.want(chat, "list_issues", false) // the key lost the server
	if err := e.store.UpdateKeyUpstreams(t.Context(), chatKey, annID, []string{ghServer}); err != nil {
		t.Fatal(err)
	}
	e.want(chat, "list_issues", true)
	if err := e.store.DeleteToolRule(t.Context(), annID, digestID, 2, nil); err != nil {
		t.Fatal(err)
	}
	e.want(chat, "list_issues", false)
}

func TestWhitelistRuleNeverPassesToAReplacementServer(t *testing.T) {
	e := newRuleEnv(t)
	own := &store.UserUpstream{ID: "us_1", UserID: annID, Name: ghServer, URL: e.url, CreatedAt: time.Now()}
	add := func() {
		t.Helper()
		if err := e.store.CreateUserUpstream(t.Context(), own); err != nil {
			t.Fatal(err)
		}
		e.ForgetUser(annID)
	}
	remove := func() {
		t.Helper()
		if err := e.store.DeleteUserUpstream(t.Context(), annID, own.ID); err != nil {
			t.Fatal(err)
		}
		e.ForgetUser(annID)
	}
	e.allow(nil, ghSearch)
	e.want(e.client(chatKey), ghSearch, true)
	add() // same name and address, but another server
	e.want(e.client(chatKey), ghSearch, false)
	remove()
	e.want(e.client(chatKey), ghSearch, true)

	add()
	e.allow(nil, ghSearch) // now for the own one
	e.want(e.client(codeKey), ghSearch, true)
	remove()
	e.want(e.client(codeKey), ghSearch, false)
	own.ID = "us_2" // added again
	add()
	e.want(e.client(cursorKey), ghSearch, false)
	remove()

	e.allow(nil, ghSearch)
	e.configure(githubUpstream(t)) // the same name at another address
	e.ForgetUser(annID)
	e.want(e.client(benRule), ghSearch, false)
	k, err := e.store.KeyByID(t.Context(), chatKey)
	if err != nil {
		t.Fatal(err)
	}
	if e.matchingRule(t.Context(), k, store.ToolTarget{Provider: e.providerOf(t.Context(), k, ghServer),
		Server: ghServer, Tool: ghSearch}, toolselect.Call{}).ID != "" {
		t.Error("the rule covers the new address")
	}
	if _, err := e.forward(t.Context(), k, ghServer, ghSearch, "config:old", nil); !errors.Is(err, errProviderChanged) {
		t.Errorf("a server that changed during the call got it: %v", err)
	}
}

func TestWhitelistFailureKeepsTheGate(t *testing.T) {
	e := newRuleEnv(t)
	e.allow(nil, ghSearch)
	chat := e.client(chatKey)
	if _, err := e.store.DB().ExecContext(t.Context(), `ALTER TABLE tool_rule_keys RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	e.want(chat, ghSearch, false)
	if !strings.Contains(e.logs.String(), "whitelist not used") {
		t.Error("the failure is not in the log")
	}
}

func TestBlockedCallIsBoundToItsServer(t *testing.T) {
	e := newRuleEnv(t)
	chat := e.client(chatKey)
	e.want(chat, ghSearch, false)
	e.want(chat, ghWrite, false) // reuses the request of the first call
	ch, err := e.store.PendingChallenge(t.Context(), chatKey, time.Now())
	if err != nil || len(e.ntf.calls) != 1 || ch.ToolName != ghServer+NamespaceSep+ghSearch {
		t.Fatalf("request %+v, %v, %d notifications", ch, err, len(e.ntf.calls))
	}
	if key, err := e.store.KeyByID(t.Context(), chatKey); err != nil || ch.Provider == "" ||
		ch.Provider != e.providerOf(t.Context(), key, ghServer) {
		t.Errorf("bound to %q, %v", ch.Provider, err)
	}
	free, err := e.store.KeyByID(t.Context(), "k_1")
	if err != nil {
		t.Fatal(err)
	}
	target := store.ToolTarget{Provider: e.providerOf(t.Context(), free, ghServer), Server: ghServer, Tool: ghSearch}
	if target.Provider == "" || e.matchingRule(t.Context(), free, target, toolselect.Call{}).ID != "" {
		t.Errorf("a key without an owner: %+v", target)
	}
}
