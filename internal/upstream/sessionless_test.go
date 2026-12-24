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
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
)

// sessionlessServer can be replaced while a client uses it.
type sessionlessServer struct {
	handler  atomic.Pointer[mcp.StreamableHTTPHandler]
	requests atomic.Int32
	down     atomic.Bool
	wait     atomic.Pointer[chan struct{}]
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
	if wait := s.wait.Load(); wait != nil {
		<-*wait
	}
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

func TestOldToolListIsReadAgain(t *testing.T) {
	s, u, _ := newSessionless(t)
	gen := u.Generation()
	s.serve("a", "b")
	before := s.requests.Load()
	for range 5 {
		u.CheckTools()
	}
	if s.requests.Load() != before || u.Generation() != gen {
		t.Error("a new tool list was read again")
	}
	u.toolsAge = time.Nanosecond
	check := func(want uint64, tools string) {
		t.Helper()
		sess, old, err := u.current()
		if err != nil {
			t.Fatal(err)
		}
		u.checkTools(sess, old)
		got, now, err := u.ToolSet(t.Context())
		if err != nil || now != want || strings.Join(names(got), " ") != tools {
			t.Errorf("tools %v of generation %d, want %s of %d, %v", names(got), now, tools, want, err)
		}
	}
	check(gen+1, "a b")
	check(gen+1, "a b") // unchanged: no rebuild
	s.serve("c")
	s.down.Store(true)
	check(gen+1, "a b") // failed: the last list stays
	s.down.Store(false)
	check(gen+2, "c")
	if _, err := u.Call(t.Context(), "c", nil); err != nil {
		t.Errorf("the new tool: %v", err)
	}
}

func TestToolCheckDoesNotDelayItsCaller(t *testing.T) {
	s, u, _ := newSessionless(t)
	gen := u.Generation()
	u.toolsAge = time.Nanosecond
	s.serve("b")
	release := make(chan struct{})
	s.wait.Store(&release)
	u.CheckTools() // returns while the server still waits
	if u.Generation() != gen {
		t.Error("the generation changed before the server answered")
	}
	close(release)
	for deadline := time.Now().Add(5 * time.Second); u.Generation() == gen; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the change was not noticed")
		}
	}
}
