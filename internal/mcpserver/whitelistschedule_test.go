package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func scheduledSearch(t *testing.T, e *ruleEnv) store.ToolTarget {
	t.Helper()
	s := &store.Schedule{ID: "s_read", UserID: annID, Name: "Reports", Zone: "UTC", Repeat: "daily",
		Start: "2000-01-01T00:00", Minutes: 1440, ReadOnly: true}
	if err := e.store.SaveSchedule(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	key, err := e.store.KeyByID(t.Context(), chatKey)
	if err != nil {
		t.Fatal(err)
	}
	target := store.ToolTarget{Provider: e.providerOf(t.Context(), key, ghServer), Server: ghServer, Tool: ghSearch}
	rule := &store.ToolRule{ID: digestID, UserID: annID, Schedule: s, AllKeys: true,
		CreatedAt: time.Now(), Tools: []store.ToolTarget{target}}
	if err := e.store.SaveToolRule(t.Context(), rule, true); err != nil {
		t.Fatal(err)
	}
	return target
}

// Keep the original client and tool handler open across an upstream restart.
// The replacement accepts the same call but no longer declares it read-only.
func TestScheduledSearchRechecksHintAfterReconnect(t *testing.T) {
	const ruleField = "rule="
	var calls atomic.Int32
	var current atomic.Pointer[mcp.StreamableHTTPHandler]
	restart := func(hints *mcp.ToolAnnotations) {
		srv := mcp.NewServer(&mcp.Implementation{Name: ghServer, Version: "1"}, nil)
		mcp.AddTool(srv, &mcp.Tool{Name: ghSearch, Annotations: hints}, func(context.Context, *mcp.CallToolRequest,
			struct {
				Q string `json:"q"`
			}) (*mcp.CallToolResult, any, error) {
			calls.Add(1)
			return textResult("ran " + ghSearch), nil, nil
		})
		current.Store(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil))
	}
	restart(&mcp.ToolAnnotations{ReadOnlyHint: true})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		current.Load().ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	e := newRuleEnv(t)
	e.configure(ts.URL)
	u, err := e.pool.Get(ghServer)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = u.Close() })
	target := scheduledSearch(t, e)
	client := e.client(chatKey)
	e.want(client, ghSearch, true)
	restart(nil)
	e.want(client, ghSearch, false)
	if calls.Load() != 1 || strings.Count(e.logs.String(), ruleField+digestID) != 1 {
		t.Fatalf("calls=%d, log: %s", calls.Load(), e.logs)
	}
	other := &store.ToolRule{ID: "r_other", UserID: annID, AllKeys: true, CreatedAt: time.Now(),
		Tools: []store.ToolTarget{target}}
	if err := e.store.SaveToolRule(t.Context(), other, true); err != nil {
		t.Fatal(err)
	}
	e.want(client, ghSearch, true)
	if calls.Load() != 2 || !strings.Contains(e.logs.String(), ruleField+other.ID) {
		t.Fatalf("calls=%d, log: %s", calls.Load(), e.logs)
	}
}
