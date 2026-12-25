package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// growingUpstream is a server to which add adds tools.
func growingUpstream(t *testing.T, names ...string) (url string, add func(name string)) {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: ghServer, Version: "1"}, nil)
	add = func(name string) {
		mcp.AddTool(srv, &mcp.Tool{Name: name}, func(context.Context, *mcp.CallToolRequest, struct {
			Q string `json:"q"`
		}) (*mcp.CallToolResult, any, error) {
			return textResult("ran " + name), nil, nil
		})
	}
	for _, name := range names {
		add(name)
	}
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)
	return ts.URL, add
}

// allowPattern saves a rule of ann for all her keys and the server of now.
func (e *ruleEnv) allowPattern(pattern string) {
	e.t.Helper()
	owner := annID
	provider := e.providerOf(e.t.Context(), &store.Key{ID: probeKey, UserID: &owner}, ghServer)
	rules, err := e.store.ListToolRules(e.t.Context(), owner)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.store.SaveToolRule(e.t.Context(), &store.ToolRule{ID: digestID, UserID: owner, AllKeys: true,
		Patterns:  []store.ToolPattern{{Provider: provider, Server: ghServer, Pattern: pattern}},
		CreatedAt: time.Now()}, len(rules) == 0); err != nil {
		e.t.Fatal(err)
	}
}

func TestPatternFollowsNewToolsOfItsServerOnly(t *testing.T) {
	e := newRuleEnv(t)
	url, add := growingUpstream(t, "list_issues", ghWrite)
	reload := func() { // the proxy reads the tool list of a server again
		e.configure(url)
		e.ForgetUser(annID)
		e.ForgetUser(benID)
	}
	reload()
	e.allow(nil, "list_issues") // a selection of what there is now
	add("list_releases")
	reload()
	e.want(e.client(chatKey), "list_issues", true)
	e.want(e.client(chatKey), "list_releases", false)

	chat := e.client(codeKey)
	e.want(chat, "list_releases", false)
	before, err := e.store.PendingChallenge(t.Context(), codeKey, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	e.allowPattern("list_*") // applies to the open connection at once
	e.want(chat, "list_releases", true)
	e.want(chat, "list_issues", true)
	e.want(chat, ghWrite, false)
	add("list_tags")
	add("delete_all")
	reload()
	later := e.client(cursorKey)
	e.want(later, "list_tags", true)
	e.want(later, "delete_all", false)
	e.want(e.client(benRule), "list_tags", false)
	after, err := e.store.PendingChallenge(t.Context(), codeKey, time.Now())
	if err != nil || *after != *before {
		t.Errorf("the open request changed: %+v, %v", after, err)
	}
	e.noSession(chatKey, codeKey, cursorKey, benRule)
	if !strings.Contains(e.logs.String(), "rule="+digestID) {
		t.Error("the log does not name the rule")
	}
	e.allowPattern("*_none")
	e.want(chat, "list_releases", false)
}

func TestPatternNeverPassesToAnotherServerOrAccount(t *testing.T) {
	e := newLinkEnv(t)
	later := time.Now().Add(time.Hour)
	e.link(annID, "first", later)
	e.allowPattern("*")
	e.want(e.client(chatKey), ghSearch, true)
	e.want(e.client(chatKey), ghWrite, true)
	e.link(annID, "second", later)
	e.want(e.client(chatKey), ghSearch, false)
	e.allowPattern("*")
	e.want(e.client(codeKey), ghSearch, true)
	e.restart(config.UpstreamConfig{Name: ghServer, URL: githubUpstream(t)})
	e.want(e.client(codeKey), ghSearch, false)

	e.allowPattern("*")
	if _, err := e.store.DB().ExecContext(t.Context(), `ALTER TABLE tool_rule_patterns RENAME TO gone`); err != nil {
		t.Fatal(err)
	}
	e.want(e.client(cursorKey), ghSearch, false)
}

// A pattern allows no call to a tool that the key's client does not see.
func TestPatternDoesNotExposeATool(t *testing.T) {
	e := newRuleEnv(t)
	e.allowPattern("*")
	res, err := e.client(chatKey).CallTool(t.Context(), &mcp.CallToolParams{Name: ghServer + NamespaceSep + "hidden"})
	if err == nil && !res.IsError {
		t.Errorf("a tool that the server does not list ran: %+v", res)
	}
}
