package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
)

// restartable serves a fresh MCP server per generation; a restart drops all
// session IDs, so the old ones get HTTP 404 as from a restarted upstream.
type restartable struct {
	mu     sync.Mutex
	h      http.Handler
	calls  atomic.Int32
	status atomic.Int32
}

func (r *restartable) restart() {
	srv := mcp.NewServer(&mcp.Implementation{Name: "up", Version: "1"}, nil)
	mcp.AddTool(srv, &mcp.Tool{Name: "ping"},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			r.calls.Add(1)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "pong"}}}, nil, nil
		})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil)
	r.mu.Lock()
	r.h = h
	r.mu.Unlock()
}

func (r *restartable) ServeHTTP(w http.ResponseWriter, req *http.Request) {
	if code := int(r.status.Load()); code != 0 {
		http.Error(w, http.StatusText(code), code)
		return
	}
	r.mu.Lock()
	h := r.h
	r.mu.Unlock()
	h.ServeHTTP(w, req)
}

func newRestartableUpstream(t *testing.T) (*restartable, *Upstream) {
	t.Helper()
	r := &restartable{}
	r.restart()
	ts := httptest.NewServer(r)
	t.Cleanup(ts.Close)
	u := NewFromConfig(config.UpstreamConfig{Name: "up", URL: ts.URL}, nil, ts.Client(), nil)
	t.Cleanup(func() { _ = u.Close() })
	return r, u
}

func TestCallReconnectsAfterUpstreamRestart(t *testing.T) {
	ctx := context.Background()
	r, u := newRestartableUpstream(t)
	if _, err := u.Call(ctx, "ping", nil); err != nil {
		t.Fatalf("first call: %v", err)
	}
	r.restart()
	res, err := u.Call(ctx, "ping", nil)
	if err != nil {
		t.Fatalf("a call after an upstream restart must reconnect and succeed: %v", err)
	}
	if res.IsError || r.calls.Load() != 2 {
		t.Fatalf("want 2 executed calls and a good result, got calls=%d isError=%v", r.calls.Load(), res.IsError)
	}
}

func TestCallKeepsSessionOnNonConnectionError(t *testing.T) {
	ctx := context.Background()
	_, u := newRestartableUpstream(t)
	if _, err := u.Call(ctx, "ping", []byte(`not json`)); err == nil {
		t.Fatal("bad arguments must fail")
	}
	if _, err := u.Call(ctx, "ping", nil); err != nil {
		t.Fatalf("session must survive a non-connection error: %v", err)
	}
}

func TestFailureReasonAuth(t *testing.T) {
	ctx := context.Background()
	r, u := newRestartableUpstream(t)
	r.status.Store(http.StatusUnauthorized)
	_, err := u.Call(ctx, "ping", nil)
	if err == nil {
		t.Fatal("a 401 upstream must fail")
	}
	if got := u.FailureReason(err); got != ReasonAuth {
		t.Fatalf("401: got reason %q, want %q", got, ReasonAuth)
	}
	r.status.Store(0)
	if _, err := u.Call(ctx, "ping", nil); err != nil {
		t.Fatalf("recovered upstream: %v", err)
	}
	if got := u.FailureReason(errors.New("boom")); got != ReasonOther {
		t.Fatalf("auth flag must clear after a good answer, got %q", got)
	}
}

func TestFailureReasonCategories(t *testing.T) {
	u := &Upstream{}
	cases := map[error]string{
		fmt.Errorf("x: %w", mcp.ErrConnectionClosed):  ReasonClosed,
		fmt.Errorf("x: %w", mcp.ErrSessionMissing):    ReasonClosed,
		fmt.Errorf("x: %w", context.DeadlineExceeded): ReasonTimeout,
		errors.New("boom"):                            ReasonOther,
	}
	for in, want := range cases {
		if got := u.FailureReason(in); got != want {
			t.Errorf("%v: got %q, want %q", in, got, want)
		}
	}
}
