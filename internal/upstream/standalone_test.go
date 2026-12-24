package upstream

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
)

// TestServerWithoutAnAnswerToTheStreamRequest has a server with sessions that
// never answers the GET for messages outside of a request.
func TestServerWithoutAnAnswerToTheStreamRequest(t *testing.T) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "up", Version: "1"}, nil)
	mcp.AddTool(srv, &mcp.Tool{Name: "a"},
		func(ctx context.Context, req *mcp.CallToolRequest, _ struct{}) (*mcp.CallToolResult, any, error) {
			_ = req.Session.NotifyProgress(ctx, &mcp.ProgressNotificationParams{ProgressToken: "p", Progress: 1})
			return &mcp.CallToolResult{}, nil, nil
		})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil)
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			<-release
			return
		}
		r.Header.Set("Mcp-Protocol-Version", "2025-06-18")
		h.ServeHTTP(w, r)
	}))
	t.Cleanup(ts.Close)
	t.Cleanup(func() { close(release) })
	u := NewFromConfig(config.UpstreamConfig{Name: "up", URL: ts.URL}, nil, ts.Client(), nil)
	used := make(chan error, 1)
	go func() {
		_, err := u.Call(t.Context(), "a", nil)
		_ = u.Close()
		used <- err
	}()
	select {
	case err := <-used:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the connection waits for the stream")
	}
}
