package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// directTransport serves requests without a network, for the fake clock.
type directTransport struct {
	handler atomic.Pointer[mcp.StreamableHTTPHandler]
	refused atomic.Int32 // requests to the host "down"
}

func (d *directTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	if r.URL.Host == "down" {
		d.refused.Add(1)
		rec.WriteHeader(http.StatusServiceUnavailable)
	} else {
		d.handler.Load().ServeHTTP(rec, r)
	}
	return rec.Result(), nil
}

func (d *directTransport) serve(tool string) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "up", Version: "1"}, nil)
	mcp.AddTool(srv, &mcp.Tool{Name: tool},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{}, nil, nil
		})
	d.handler.Store(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
}

// onlyTool returns the tool that a client of the key sees next to auth.
func onlyTool(t *testing.T, p *Proxy, key *store.Key) string {
	t.Helper()
	srv, err := p.ServerFor(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	synctest.Wait() // for a check in the background
	sess := connectClient(t, srv)
	defer func() { _ = sess.Close() }()
	res, err := sess.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range res.Tools {
		if tool.Name != AuthToolName {
			return tool.Name
		}
	}
	return ""
}

// TestToolsStayCurrentWhileAnotherUpstreamFails has a server that changes its
// tools without a new connection, next to one that is always down.
func TestToolsStayCurrentWhileAnotherUpstreamFails(t *testing.T) {
	const toolsAge, live, gone = 5 * time.Minute, "live", "gone"
	for name, tc := range map[string]struct {
		servers []string
		every   time.Duration
	}{
		"frequent requests":         {[]string{live, gone}, time.Second},
		"rare requests":             {[]string{live, gone}, rebuildAfter + time.Second},
		"nothing fails, frequent":   {[]string{live}, time.Second},
		"nothing fails, but seldom": {[]string{live}, rebuildAfter + time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				d := &directTransport{}
				d.serve("old")
				transport := &http.Transport{}
				transport.RegisterProtocol("http", d)
				p, _, key := newTestProxy(t, "")
				p.pool = upstream.NewPool(identified(config.UpstreamConfig{Name: live, URL: "http://up/"},
					config.UpstreamConfig{Name: gone, URL: "http://down/"}), p.store, &http.Client{Transport: transport}, p.logger)
				t.Cleanup(func() {
					for _, u := range p.pool.All() {
						_ = u.Close()
					}
				})
				key.Upstreams = tc.servers
				tool := func() string { return onlyTool(t, p, key) }
				if got := tool(); got != "live__old" {
					t.Fatalf("first tool list: %q", got)
				}
				perBuild, begin := d.refused.Load(), time.Now()
				d.serve("new")
				for got := ""; got != "live__new"; got = tool() {
					if time.Since(begin) > toolsAge+2*(rebuildAfter+tc.every) {
						t.Fatalf("after %v the key still has %q", time.Since(begin), got)
					}
					time.Sleep(tc.every)
				}
				if builds := int32(time.Since(begin)/rebuildAfter) + 1; d.refused.Load() > builds*perBuild {
					t.Errorf("the failing server got %d requests in %v, one build sends %d",
						d.refused.Load(), time.Since(begin), perBuild)
				}
			})
		})
	}
}
