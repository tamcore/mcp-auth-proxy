package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
)

// pager answers tools/list with a scripted page per cursor and records the
// cursors it was asked for.
type pager struct {
	mu      sync.Mutex
	cursors []string
	page    func(ctx context.Context, cursor string) (*mcp.ListToolsResult, error)
}

func (p *pager) asked() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.Clone(p.cursors)
}

func (p *pager) upstream(t *testing.T) *Upstream {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "up", Version: "1"}, nil)
	srv.AddTool(tool("unused"), func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{}, nil
	})
	srv.AddReceivingMiddleware(func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			params, ok := req.GetParams().(*mcp.ListToolsParams)
			if !ok {
				return next(ctx, method, req)
			}
			p.mu.Lock()
			p.cursors = append(p.cursors, params.Cursor)
			p.mu.Unlock()
			return p.page(ctx, params.Cursor)
		}
	})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)
	u := NewFromConfig(config.UpstreamConfig{Name: "up", URL: ts.URL}, nil, nil, nil)
	t.Cleanup(func() { _ = u.Close() })
	return u
}

func anyObject() map[string]any { return map[string]any{"type": "object"} }

func tool(name string) *mcp.Tool {
	return &mcp.Tool{Name: name, InputSchema: anyObject()}
}

func names(tools []mcp.Tool) []string {
	out := make([]string, 0, len(tools))
	for _, t := range tools {
		out = append(out, t.Name)
	}
	return out
}

func TestToolSetReadsEveryPageInOrder(t *testing.T) {
	for name, tc := range map[string]struct {
		pages   map[string]*mcp.ListToolsResult
		tools   []string
		cursors []string
	}{
		"empty list":  {map[string]*mcp.ListToolsResult{"": {Tools: []*mcp.Tool{}}}, []string{}, []string{""}},
		"single page": {map[string]*mcp.ListToolsResult{"": {Tools: []*mcp.Tool{tool("a")}}}, []string{"a"}, []string{""}},
		"three pages, one empty": {map[string]*mcp.ListToolsResult{
			"":   {Tools: []*mcp.Tool{tool("a")}, NextCursor: "p2"},
			"p2": {Tools: []*mcp.Tool{}, NextCursor: "p3"},
			"p3": {Tools: []*mcp.Tool{tool("b")}},
		}, []string{"a", "b"}, []string{"", "p2", "p3"}},
	} {
		t.Run(name, func(t *testing.T) {
			p := &pager{page: func(_ context.Context, cursor string) (*mcp.ListToolsResult, error) {
				return tc.pages[cursor], nil
			}}
			u := p.upstream(t)
			for range 2 { // the second read uses the cached connection
				tools, gen, err := u.ToolSet(t.Context())
				if err != nil {
					t.Fatal(err)
				}
				if got := names(tools); !slices.Equal(got, tc.tools) || gen != 1 {
					t.Fatalf("tools %v (generation %d), want %v", got, gen, tc.tools)
				}
			}
			if got := p.asked(); !slices.Equal(got, tc.cursors) {
				t.Fatalf("cursors %q, want %q", got, tc.cursors)
			}
		})
	}
}

// pagerWithLaterPages serves first, and then later until healthy.
func pagerWithLaterPages(first *mcp.ListToolsResult, healthy *atomic.Bool,
	later func(context.Context, string) (*mcp.ListToolsResult, error)) *pager {
	return &pager{page: func(ctx context.Context, cursor string) (*mcp.ListToolsResult, error) {
		if cursor == "" {
			return first, nil
		}
		if healthy.Load() {
			return &mcp.ListToolsResult{Tools: []*mcp.Tool{tool("b")}}, nil
		}
		return later(ctx, cursor)
	}}
}

func TestIncompleteToolListIsNeverUsed(t *testing.T) {
	first := &mcp.ListToolsResult{Tools: []*mcp.Tool{tool("a")}, NextCursor: "p2"}
	const stalled = "did not answer in time"
	big := tool("big")
	big.Description = strings.Repeat("x", 6<<20)
	for name, tc := range map[string]struct {
		later func(ctx context.Context, cursor string) (*mcp.ListToolsResult, error)
		want  string
	}{
		"repeated cursor": {func(context.Context, string) (*mcp.ListToolsResult, error) { return first, nil }, "repeated"},
		"page two fails": {func(context.Context, string) (*mcp.ListToolsResult, error) {
			return nil, errors.New("boom")
		}, "RPC error -32603"},
		"page two stalls": {func(ctx context.Context, _ string) (*mcp.ListToolsResult, error) {
			select {
			case <-ctx.Done():
			case <-time.After(5 * time.Second):
			}
			return nil, errors.New("too late")
		}, stalled},
		"too large": {func(_ context.Context, cursor string) (*mcp.ListToolsResult, error) {
			return &mcp.ListToolsResult{Tools: []*mcp.Tool{big}, NextCursor: cursor + "x"}, nil
		}, "larger than"},
		"endless": {func(_ context.Context, cursor string) (*mcp.ListToolsResult, error) {
			return &mcp.ListToolsResult{Tools: []*mcp.Tool{}, NextCursor: cursor + "x"}, nil
		}, "more than"},
	} {
		t.Run(name, func(t *testing.T) {
			var healthy atomic.Bool
			p := pagerWithLaterPages(first, &healthy, tc.later)
			u := p.upstream(t)
			wait := 30 * time.Second
			if tc.want == stalled {
				wait = time.Second
			}
			ctx, cancel := context.WithTimeout(t.Context(), wait)
			defer cancel()
			tools, _, err := u.ToolSet(ctx)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got %v and error %v, want %q", names(tools), err, tc.want)
			}
			if gen := u.Generation(); gen != 0 {
				t.Fatalf("a failed discovery published generation %d", gen)
			}
			healthy.Store(true)
			tools, gen, err := u.ToolSet(t.Context())
			if err != nil || gen != 1 || fmt.Sprint(names(tools)) != "[a b]" {
				t.Fatalf("after recovery: %v, generation %d, %v", names(tools), gen, err)
			}
		})
	}
}

func TestCursorsCountTowardsTheToolListBudget(t *testing.T) {
	var healthy atomic.Bool
	secret := strings.Repeat("c", 400)
	p := &pager{page: func(_ context.Context, cursor string) (*mcp.ListToolsResult, error) {
		if healthy.Load() {
			return &mcp.ListToolsResult{Tools: []*mcp.Tool{tool("a")}}, nil
		}
		return &mcp.ListToolsResult{Tools: []*mcp.Tool{}, NextCursor: secret + strings.Repeat("x", len(cursor)%7+1)}, nil
	}}
	u := p.upstream(t)
	u.toolListBudget = 1000
	_, _, err := u.ToolSet(t.Context())
	if err == nil || !strings.Contains(err.Error(), "larger than 1000 bytes") || strings.Contains(err.Error(), secret) {
		t.Fatalf("want a size error without the cursor, got %v", err)
	}
	if got := len(p.asked()); got != 3 {
		t.Fatalf("stopped after %d pages, want 3", got)
	}
	if gen := u.Generation(); gen != 0 {
		t.Fatalf("a failed discovery published generation %d", gen)
	}
	healthy.Store(true)
	if tools, gen, err := u.ToolSet(t.Context()); err != nil || gen != 1 || len(tools) != 1 {
		t.Fatalf("after recovery: %v, generation %d, %v", names(tools), gen, err)
	}
}
