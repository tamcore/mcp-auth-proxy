package upstream

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
)

// sessionlessServer can be replaced while a client uses it.
type sessionlessServer struct {
	handler  atomic.Pointer[mcp.StreamableHTTPHandler]
	requests atomic.Int32
	down     atomic.Bool
}

func (s *sessionlessServer) serve(tools ...string) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "up", Version: "1"}, nil)
	for _, name := range tools {
		mcp.AddTool(srv, &mcp.Tool{Name: name},
			func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
				return &mcp.CallToolResult{}, nil, nil
			})
	}
	s.handler.Store(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
}

func (s *sessionlessServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.requests.Add(1)
	if s.down.Load() {
		http.Error(w, "down", http.StatusBadGateway)
		return
	}
	s.handler.Load().ServeHTTP(w, r)
}

func newSessionless(t *testing.T) (*sessionlessServer, *Upstream, *syncBuffer) {
	t.Helper()
	s, logs := &sessionlessServer{}, &syncBuffer{}
	s.serve("a")
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	u := NewFromConfig(config.UpstreamConfig{Name: "up", URL: ts.URL}, nil, ts.Client(),
		slog.New(slog.NewJSONHandler(logs, nil)))
	t.Cleanup(func() { _ = u.Close() })
	if _, err := u.Tools(t.Context()); err != nil {
		t.Fatal(err)
	}
	sess, _, err := u.current()
	if err != nil || !sessionless(sess) {
		t.Fatalf("the test server must use a protocol without sessions: %v", err)
	}
	return s, u, logs
}

func TestCallsWithoutSessionsReuseTheConnection(t *testing.T) {
	s, u, logs := newSessionless(t)
	gen, before := u.Generation(), s.requests.Load()
	const calls = 4
	for range calls {
		if _, err := u.Call(t.Context(), "a", nil); err != nil {
			t.Fatal(err)
		}
	}
	if sent := s.requests.Load() - before; sent != calls || u.Generation() != gen {
		t.Errorf("%d calls sent %d requests, and the generation went from %d to %d", calls, sent, gen, u.Generation())
	}
	if bytes.Contains(logs.Bytes(), []byte("session lost")) {
		t.Error("the log reports a lost session of a healthy upstream")
	}
}

func TestFailedCallWithoutSessionsReadsTheToolsAgain(t *testing.T) {
	s, u, _ := newSessionless(t)
	gen := u.Generation()
	s.down.Store(true)
	if _, err := u.Call(t.Context(), "a", nil); err == nil {
		t.Fatal("the call must fail")
	}
	s.down.Store(false)
	s.serve("b")
	if _, err := u.Call(t.Context(), "b", nil); err != nil {
		t.Fatalf("the next call must connect again: %v", err)
	}
	tools, err := u.Tools(t.Context())
	if err != nil || strings.Join(names(tools), " ") != "b" || u.Generation() == gen {
		t.Errorf("tools %v, generation %d after %d, %v", names(tools), u.Generation(), gen, err)
	}
}
