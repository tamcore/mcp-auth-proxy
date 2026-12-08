package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestFailingUpstreamIsNotAskedOnEveryRequest(t *testing.T) {
	var hits atomic.Int32
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)
	p, _, key := newTestProxy(t, down.URL)
	ctx := context.Background()
	for range 5 {
		if _, err := p.ServerFor(ctx, key); err != nil {
			t.Fatal(err)
		}
	}
	first := hits.Load()
	if first == 0 {
		t.Fatal("upstream never asked")
	}
	for range 5 {
		_, _ = p.ServerFor(ctx, key)
	}
	if hits.Load() != first {
		t.Fatalf("a failing upstream was asked again on every request: %d then %d hits", first, hits.Load())
	}
}

func TestServerRebuiltWhenUpstreamToolsChange(t *testing.T) {
	ctx := context.Background()
	newSrv := func(tool string) http.Handler {
		s := mcp.NewServer(&mcp.Implementation{Name: "up", Version: "1"}, nil)
		mcp.AddTool(s, &mcp.Tool{Name: tool},
			func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
				return &mcp.CallToolResult{}, nil, nil
			})
		return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s }, nil)
	}
	var cur atomic.Pointer[http.Handler]
	first := newSrv("old")
	cur.Store(&first)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		(*cur.Load()).ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	proxy, _, key := newTestProxy(t, ts.URL)
	before, err := proxy.ServerFor(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	second := newSrv("new")
	cur.Store(&second)
	u, err := proxy.pool.Get("echo")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = u.Close() })
	_, _ = u.Call(ctx, "new", nil) // the ping finds the session gone and reconnects
	after, err := proxy.ServerFor(ctx, key)
	if err != nil {
		t.Fatal(err)
	}
	if after == before {
		t.Fatal("a reconnect with a new tool list must rebuild the key's server")
	}
	names := map[string]bool{}
	res, err := connectClient(t, after).ListTools(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		names[tool.Name] = true
	}
	if !names["echo__new"] || names["echo__old"] {
		t.Fatalf("tools after rebuild: %v", names)
	}
}
