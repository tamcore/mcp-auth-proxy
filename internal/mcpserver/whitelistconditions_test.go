package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
)

const (
	pullRead, searchCode = "pull_request_read", "search_code"
	ourPull              = `(method="get_diff", owner="tamcore", repo="mcp-auth-proxy")`
	pullArgs             = `{"owner":"tamcore","repo":"mcp-auth-proxy","method":"get_diff",` +
		`"pullNumber":12345678901234567890}`
)

// repoUpstream is a server with one tool for a repository and one without its
// fields. got has the arguments of the last call as they arrived.
func repoUpstream(t *testing.T, schema string) (url string, got *atomic.Value) {
	t.Helper()
	got = &atomic.Value{}
	srv := mcp.NewServer(&mcp.Implementation{Name: ghServer, Version: "1"}, nil)
	run := func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		got.Store(string(req.Params.Arguments))
		return textResult("ran"), nil
	}
	srv.AddTool(&mcp.Tool{Name: pullRead, InputSchema: json.RawMessage(schema)}, run)
	srv.AddTool(&mcp.Tool{Name: searchCode,
		InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string"}}}`)}, run)
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)
	return ts.URL, got
}

const pullSchema = `{"type":"object","required":["owner","repo","method"],"properties":{"owner":{"type":"string"},
"repo":{"type":"string"},"method":{"type":"string","enum":["get","get_diff"]},"pullNumber":{"type":"number"}}}`

// allowWhen replaces the rule of ann by one with these entries for all her keys.
func (e *ruleEnv) allowWhen(entries ...store.ToolPattern) {
	e.t.Helper()
	owner := annID
	provider := e.providerOf(e.t.Context(), &store.Key{ID: probeKey, UserID: &owner}, ghServer)
	for i := range entries {
		entries[i].Provider, entries[i].Server = provider, ghServer
	}
	rules, err := e.store.ListToolRules(e.t.Context(), owner)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.store.SaveToolRule(e.t.Context(), &store.ToolRule{ID: digestID, UserID: owner, AllKeys: true,
		Patterns: entries, CreatedAt: time.Now()}, len(rules) == 0); err != nil {
		e.t.Fatal(err)
	}
}

func (e *ruleEnv) ran(c *mcp.ClientSession, tool, args string) bool {
	e.t.Helper()
	res, err := c.CallTool(e.t.Context(), &mcp.CallToolParams{Name: ghServer + NamespaceSep + tool,
		Arguments: json.RawMessage(args)})
	if err != nil {
		e.t.Fatal(err)
	}
	return !res.IsError
}

func TestConditionsDecideForEachCall(t *testing.T) {
	e := newRuleEnv(t)
	url, got := repoUpstream(t, pullSchema)
	e.configure(url)
	chat := e.client(chatKey)
	if e.ran(chat, pullRead, pullArgs) {
		t.Fatal("a call ran without a rule")
	}
	before, err := e.store.PendingChallenge(t.Context(), chatKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e.allowWhen(store.ToolPattern{Pattern: "*", Conditions: ourPull}) // applies to the open connection
	if !e.ran(chat, pullRead, pullArgs) || got.Load() != pullArgs {
		t.Errorf("the server got %v", got.Load())
	}
	for _, args := range []string{
		strings.Replace(pullArgs, `"tamcore"`, `"argument-mark"`, 1),
		strings.Replace(pullArgs, "get_diff", "get", 1),
		strings.Replace(pullArgs, `"repo"`, `"repository"`, 1),
		strings.Replace(pullArgs, "{", `{"\u006fwner":"argument-mark",`, 1),
		"{}",
	} {
		if e.ran(chat, pullRead, args) {
			t.Errorf("%s ran", args)
		}
	}
	if e.ran(chat, searchCode, strings.Replace(pullArgs, "{", `{"query":"repo:tamcore/mcp-auth-proxy",`, 1)) {
		t.Error("a tool without the fields ran")
	}
	after, err := e.store.PendingChallenge(t.Context(), chatKey, time.Now())
	if err != nil || *after != *before {
		t.Errorf("the open request changed: %+v, %v", after, err)
	}
	e.noSession(chatKey, benRule)
	for _, secret := range []string{argMark, "tamcore", "get_diff"} {
		if strings.Contains(e.logs.String(), secret) {
			t.Errorf("%s is in the log", secret)
		}
	}
	if e.ran(e.client(benRule), pullRead, pullArgs) {
		t.Error("the rule covers another account")
	}
}

// A field that is gone or has another type is no reason to skip the condition.
func TestConditionsNeedTheFieldsOfTheRegisteredTool(t *testing.T) {
	e := newRuleEnv(t)
	for name, schema := range map[string]string{
		"without the field": strings.Replace(pullSchema, `"repo":{"type":"string"},`, "", 1),
		"another type":      strings.Replace(pullSchema, `"repo":{"type":"string"}`, `"repo":{"type":"array"}`, 1),
		"another choice":    strings.Replace(pullSchema, `,"get_diff"`, "", 1),
		"no fields":         `{"type":"object"}`,
		"another spelling":  strings.Replace(pullSchema, `"properties"`, `"Properties"`, 1),
		"a spelled type":    strings.Replace(pullSchema, `"repo":{"type"`, `"repo":{"Type"`, 1),
		"another constant":  strings.Replace(pullSchema, `"get_diff"]`, `"get_diff"],"const":"get"`, 1),
	} {
		url, _ := repoUpstream(t, schema)
		e.configure(url)
		e.ForgetUser(annID)
		e.allowWhen(store.ToolPattern{Pattern: pullRead, Conditions: ourPull})
		if e.ran(e.client(codeKey), pullRead, pullArgs) {
			t.Errorf("the call ran with a schema with %s", name)
		}
	}
}

func TestDamagedConditionsKeepTheGate(t *testing.T) {
	e := newRuleEnv(t)
	url, _ := repoUpstream(t, pullSchema)
	e.configure(url)
	e.allowWhen(store.ToolPattern{Pattern: pullRead, Conditions: `(owner="tamcore"`})
	if e.ran(e.client(chatKey), pullRead, pullArgs) || !strings.Contains(e.logs.String(), "whitelist not used") {
		t.Errorf("log: %s", e.logs)
	}
}

func TestGateDecidesTheSharedCases(t *testing.T) {
	raw, err := os.ReadFile("../toolselect/testdata/calls.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct {
		Schema any
		Calls  []struct {
			Conditions, Arguments string
			Match                 bool
		}
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	e := newRuleEnv(t)
	key, err := e.store.KeyByID(t.Context(), chatKey)
	if err != nil {
		t.Fatal(err)
	}
	tool := store.ToolTarget{Provider: e.providerOf(t.Context(), key, ghServer), Server: ghServer, Tool: pullRead}
	for _, tc := range cases.Calls {
		e.allowWhen(store.ToolPattern{Pattern: "pull_*", Conditions: tc.Conditions})
		call := toolselect.Call{Arguments: json.RawMessage(tc.Arguments), Schema: cases.Schema}
		if got := e.matchingRule(t.Context(), key, tool, call).ID != ""; got != tc.Match {
			t.Errorf("%s, %s: %v", tc.Conditions, tc.Arguments, got)
		}
	}
}

// sessions returns the open sessions of the key with both servers.
func (e *twoServers) sessions() []store.Session {
	e.t.Helper()
	open, err := e.store.SessionsOfUser(e.t.Context(), annID, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return open[bothKey]
}

// The key has a session for wiki and a rule with a condition for github.
func TestConditionsNextToASessionForAnotherServer(t *testing.T) {
	e := newTwoServers(t)
	e.authorize(bothKey, wikiServer)
	both, first := e.client(bothKey), e.sessions()
	want := func(q string, runs bool) string {
		t.Helper()
		got, _ := callText(t, both, ghServer+NamespaceSep+ghSearch, map[string]any{"q": q})
		if (got == "ran "+ghSearch) != runs || runs == strings.Contains(got, codePrompt) {
			t.Errorf("q=%s, runs %t: %q", q, runs, got)
		}
		return got
	}
	want("ours", false) // opens a request
	pending := e.pending(bothKey)
	e.allowWhen(store.ToolPattern{Pattern: "search_*", Conditions: `(q="ours")`})
	want("ours", true)
	if now := e.pending(bothKey); pending.Server != ghServer || *now != *pending ||
		!slices.Equal(e.sessions(), first) {
		t.Errorf("a match changed the request to %+v or the sessions to %+v", now, e.sessions())
	}
	want("other", false)
	if got := e.auth(both, e.ntf.last().PendingOTP); !strings.Contains(got, `covers the server "github" only`) {
		t.Errorf("the code of the miss: %q", got)
	}
	want("other", true)
	if open := e.sessions(); len(open) != 2 || !slices.Contains(open, first[0]) {
		t.Errorf("sessions %+v, before %+v", open, first)
	}
	e.wantRuns("the first server", both, wikiServer, ghWrite, true)
}

func (e *ruleEnv) pending(key string) *store.Challenge {
	e.t.Helper()
	ch, err := e.store.PendingChallenge(e.t.Context(), key, time.Now())
	if err != nil {
		e.t.Fatal(err)
	}
	return ch
}
