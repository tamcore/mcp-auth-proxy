package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestProxiedArgumentsReachUpstreamAndAuditExactly(t *testing.T) {
	got := make(chan string, 1)
	up := mcp.NewServer(&mcp.Implementation{Name: "up", Version: "1"}, nil)
	up.AddTool(&mcp.Tool{Name: echoToolName, InputSchema: map[string]any{"type": "object"}},
		func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			got <- string(req.Params.Arguments)
			return &mcp.CallToolResult{}, nil
		})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return up },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)

	p, _, key := newTestProxy(t, ts.URL)
	uid := "u_numbers"
	user := &store.User{ID: uid, Username: "numbers", CreatedAt: time.Now().UTC()}
	if err := p.store.CreateUser(t.Context(), user); err != nil {
		t.Fatal(err)
	}
	key.UserID = &uid
	if _, err := p.gate.Authorize(t.Context(), key, store.AllServers(), time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	srv, err := p.ServerFor(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	sess := connectClient(t, srv)
	for _, want := range []string{`{"id":9007199254740993}`, `{}`, `null`} {
		res, err := sess.CallTool(t.Context(), &mcp.CallToolParams{
			Name: "echo__" + echoToolName, Arguments: json.RawMessage(want)})
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError {
			t.Fatalf("%s: call failed", want)
		}
		if sent := <-got; sent != want {
			t.Errorf("upstream received %s, want %s", sent, want)
		}
		entries, err := p.store.ListAuditForUser(t.Context(), uid, store.AuditQuery{Limit: 1})
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) != 1 || entries[0].Arguments != want {
			t.Errorf("audit for %s: %+v", want, entries)
		}
	}
}
