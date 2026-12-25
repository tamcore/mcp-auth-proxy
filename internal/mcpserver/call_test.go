package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
)

// callEnds is far below the time that the upstream of these tests needs.
const callEnds = 2 * time.Second

// stuckCalls serves one key over HTTP. Its upstream reports the start of a call
// and the end of its request, and never answers.
func stuckCalls(t *testing.T) (p *Proxy, key *store.Key, address string, started, ended chan struct{}) {
	t.Helper()
	started, ended = make(chan struct{}, 1), make(chan struct{}, 1)
	p, key = hookProxy(t, func(ctx context.Context) {
		started <- struct{}{}
		<-ctx.Value(requestKey{}).(context.Context).Done()
		ended <- struct{}{}
	})
	h := mcp.NewStreamableHTTPHandler(func(r *http.Request) *mcp.Server {
		srv, err := p.ServerFor(r.Context(), key)
		if err != nil {
			t.Error(err)
		}
		return srv
	}, &mcp.StreamableHTTPOptions{Stateless: true})
	ts := httptest.NewServer(tiedToRequest(h))
	t.Cleanup(ts.Close)
	return p, key, ts.URL, started, ended
}

func tiedToRequest(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, r.WithContext(WithRequest(r.Context())))
	})
}

func wantFailedOnce(t *testing.T, p *Proxy, key *store.Key) {
	t.Helper()
	deadline := time.Now().Add(callEnds)
	for {
		entries, err := p.store.ListAuditForUser(t.Context(), *key.UserID, store.AuditQuery{})
		if err != nil {
			t.Fatal(err)
		}
		if len(entries) == 1 && entries[0].Outcome == store.AuditFailed {
			return
		}
		if time.Now().After(deadline) || len(entries) > 1 {
			t.Fatalf("%d audit entries, want one failed call", len(entries))
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func wantSignal(t *testing.T, c <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(callEnds):
		t.Errorf("no %s within %v", what, callEnds)
	}
}

// oldCall sends a call of a protocol version whose requests the SDK never ties
// to the connection.
func oldCall(ctx context.Context, address string) {
	body := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo__` + echoToolName + `","arguments":{}}}`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, strings.NewReader(body))
	if err != nil {
		return
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	req.Header.Set("Mcp-Protocol-Version", "2025-06-18")
	if resp, err := http.DefaultClient.Do(req); err == nil {
		_, _ = resp.Body.Read(make([]byte, 1)) // waits for the answer or the end of ctx
		_ = resp.Body.Close()
	}
}

func TestClientThatLeavesEndsItsCall(t *testing.T) {
	for name, call := range map[string]func(t *testing.T, address string) func(context.Context){
		"2025-06-18": func(_ *testing.T, address string) func(context.Context) {
			return func(ctx context.Context) { oldCall(ctx, address) }
		},
		"2026-07-28": func(t *testing.T, address string) func(context.Context) {
			c := mcp.NewClient(&mcp.Implementation{Name: "new", Version: "0"}, nil)
			sess, err := c.Connect(t.Context(), &mcp.StreamableClientTransport{Endpoint: address}, nil)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = sess.Close() })
			if v := sess.InitializeResult().ProtocolVersion; v != "2026-07-28" {
				t.Fatalf("the client uses protocol %s", v)
			}
			return func(ctx context.Context) {
				_, _ = sess.CallTool(ctx, &mcp.CallToolParams{Name: "echo__" + echoToolName})
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			p, key, address, started, ended := stuckCalls(t)
			send := call(t, address)
			ctx, leave := context.WithCancel(t.Context())
			defer leave()
			go send(ctx)
			wantSignal(t, started, "call at the upstream")
			leave()
			wantSignal(t, ended, "end of the call at the upstream")
			wantFailedOnce(t, p, key)
		})
	}
}

func TestCallWithoutAnAnswerEndsAtTheLimit(t *testing.T) {
	p, key, _, _, ended := stuckCalls(t)
	p.callTimeout = 200 * time.Millisecond
	start := time.Now()
	res, err := p.callProxied(t.Context(), key, echoToolName, echoToolName, toolselect.Call{})
	if err != nil || !res.IsError || time.Since(start) > callEnds {
		t.Fatalf("after %v: %+v, %v", time.Since(start), res, err)
	}
	if text := res.Content[0].(*mcp.TextContent).Text; !strings.Contains(text, "timed out") {
		t.Errorf("the client is told: %s", text)
	}
	wantSignal(t, ended, "end of the call at the upstream")
	wantFailedOnce(t, p, key)
	assertCall(t, p, "h", "laptop", "upstream_error")
}
