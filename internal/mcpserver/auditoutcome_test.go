package mcpserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestAuditRecordsHowTheCallEnded(t *testing.T) {
	up := mcp.NewServer(&mcp.Implementation{Name: "up", Version: "1"}, nil)
	mcp.AddTool(up, &mcp.Tool{Name: echoToolName},
		func(_ context.Context, _ *mcp.CallToolRequest, in struct {
			Text string `json:"text"`
		}) (*mcp.CallToolResult, any, error) {
			if in.Text == "bad" {
				return nil, nil, errors.New("tool error")
			}
			return &mcp.CallToolResult{}, nil, nil
		})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return up },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)
	for _, logResponses := range []bool{false, true} {
		p, _, key := newTestProxy(t, ts.URL)
		p.logResponses = logResponses
		uid := "u_outcome"
		user := &store.User{ID: uid, Username: "o", CreatedAt: time.Now().UTC()}
		if err := p.store.CreateUser(t.Context(), user); err != nil {
			t.Fatal(err)
		}
		key.UserID = &uid
		if _, err := p.gate.Authorize(t.Context(), key, time.Time{}); err != nil {
			t.Fatal(err)
		}
		srv, err := p.ServerFor(t.Context(), key)
		if err != nil {
			t.Fatal(err)
		}
		sess := connectClient(t, srv)
		for _, tc := range []struct {
			text, want string
			before     func()
		}{
			{"good", store.AuditSuccess, func() {}},
			{"bad", store.AuditToolError, func() {}},
			{"lost", store.AuditFailed, func() {
				u, err := p.pool.Get("echo")
				if err != nil {
					t.Fatal(err)
				}
				_ = u.Close() // a closed server gives no answer
			}},
		} {
			tc.before()
			callText(t, sess, "echo__"+echoToolName, map[string]any{textArg: tc.text})
			entries, err := p.store.ListAuditForUser(t.Context(), uid, store.AuditQuery{Limit: 1})
			if err != nil || len(entries) != 1 {
				t.Fatalf("%d entries, %v", len(entries), err)
			}
			e := entries[0]
			if e.Outcome != tc.want || e.Arguments != `{"text":"`+tc.text+`"}` {
				t.Errorf("%s: outcome %q, arguments %s", tc.text, e.Outcome, e.Arguments)
			}
			if hasResponse := e.Response != nil; hasResponse != (logResponses && tc.want != store.AuditFailed) {
				t.Errorf("%s, log_responses %v: response stored: %v", tc.text, logResponses, hasResponse)
			}
		}
	}
}
