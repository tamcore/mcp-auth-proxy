package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
	mu            sync.Mutex
	h             http.Handler
	calls         atomic.Int32
	status        atomic.Int32
	restartOnCall atomic.Bool
	noPing        atomic.Bool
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
	if r.noPing.Load() && rejectPing(w, req) {
		return
	}
	if r.restartOnCall.Load() && isMethod(req, "tools/call") {
		r.restartOnCall.Store(false)
		r.restart()
	}
	r.mu.Lock()
	h := r.h
	r.mu.Unlock()
	h.ServeHTTP(w, req)
}

func isMethod(req *http.Request, method string) bool {
	if req.Method != http.MethodPost {
		return false
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		return false
	}
	req.Body = io.NopCloser(bytes.NewReader(body))
	var msg struct{ Method string }
	return json.Unmarshal(body, &msg) == nil && msg.Method == method
}

// rejectPing answers a ping with "method not found", as a server without
// ping support does.
func rejectPing(w http.ResponseWriter, req *http.Request) bool {
	if !isMethod(req, "ping") {
		return false
	}
	var msg struct{ ID json.RawMessage }
	body, _ := io.ReadAll(req.Body)
	_ = json.Unmarshal(body, &msg)
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"method not found"}}`, msg.ID)
	return true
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

func TestCallIsNeverSentTwice(t *testing.T) {
	ctx := context.Background()
	r, u := newRestartableUpstream(t)
	if _, err := u.Call(ctx, "ping", nil); err != nil {
		t.Fatalf("first call: %v", err)
	}
	r.restartOnCall.Store(true)
	_, err := u.Call(ctx, "ping", nil)
	if err == nil || FailureReason(err) != ReasonClosed {
		t.Fatalf("a call whose session vanished after the ping must fail as closed, got %v", err)
	}
	if r.calls.Load() != 1 {
		t.Fatalf("the failed call must not be retried, executed %d times", r.calls.Load())
	}
	if sess, _, _ := u.current(); sess != nil {
		t.Fatal("a session the upstream forgot must be dropped right away")
	}
	if _, err := u.Call(ctx, "ping", nil); err != nil {
		t.Fatalf("the next call must reconnect: %v", err)
	}
}

func TestCallKeepsSessionWithoutPingSupport(t *testing.T) {
	ctx := context.Background()
	r, u := newRestartableUpstream(t)
	if err := u.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	before, _, _ := u.current()
	r.noPing.Store(true)
	if _, err := u.Call(ctx, "ping", nil); err != nil {
		t.Fatalf("an upstream without ping support must still serve calls: %v", err)
	}
	if after, _, _ := u.current(); after != before {
		t.Fatal("a ping answered with method not found must not replace the session")
	}
}

func TestCallKeepsSessionOnNonConnectionError(t *testing.T) {
	ctx := context.Background()
	_, u := newRestartableUpstream(t)
	if err := u.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	before, _, _ := u.current()
	if _, err := u.Call(ctx, "no-such-tool", nil); err == nil {
		t.Fatal("an unknown tool must fail upstream")
	}
	if _, err := u.Call(ctx, "ping", nil); err != nil {
		t.Fatalf("session must survive a non-connection error: %v", err)
	}
	if after, _, _ := u.current(); after != before {
		t.Fatal("a non-connection error must not replace the session")
	}
}

func TestClosedUpstreamDoesNotReconnect(t *testing.T) {
	ctx := context.Background()
	_, u := newRestartableUpstream(t)
	if err := u.Connect(ctx); err != nil {
		t.Fatal(err)
	}
	if err := u.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := u.Call(ctx, "ping", nil); !errors.Is(err, ErrClosed) {
		t.Fatalf("want ErrClosed, got %v", err)
	}
}

func TestFailureReasonAuth(t *testing.T) {
	ctx := context.Background()
	r, u := newRestartableUpstream(t)
	r.status.Store(http.StatusUnauthorized)
	_, err := u.Call(ctx, "ping", nil)
	if got := FailureReason(err); got != ReasonAuth {
		t.Fatalf("401: got reason %q (%v), want %q", got, err, ReasonAuth)
	}
	r.status.Store(0)
	if _, err := u.Call(ctx, "ping", nil); err != nil {
		t.Fatalf("recovered upstream: %v", err)
	}
}

func TestFailureReasonCategories(t *testing.T) {
	cases := map[error]string{
		fmt.Errorf("x: %w", mcp.ErrConnectionClosed):                    ReasonClosed,
		fmt.Errorf("x: %w", mcp.ErrSessionMissing):                      ReasonClosed,
		fmt.Errorf("x: %w", context.DeadlineExceeded):                   ReasonTimeout,
		fmt.Errorf("%w: %w", ErrAuthRejected, context.DeadlineExceeded): ReasonAuth,
		errors.New("boom"): ReasonOther,
	}
	for in, want := range cases {
		if got := FailureReason(in); got != want {
			t.Errorf("%v: got %q, want %q", in, got, want)
		}
	}
}
