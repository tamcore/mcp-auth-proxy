package mcpserver

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
)

// failingEcho serves an echo tool that answers "bad" with an error.
func failingEcho(t *testing.T) string {
	t.Helper()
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
	return ts.URL
}

func TestAuditRecordsHowTheCallEnded(t *testing.T) {
	url := failingEcho(t)
	for _, logResponses := range []bool{false, true} {
		p, _, key := newTestProxy(t, url)
		p.logResponses = logResponses
		uid := "u_outcome"
		user := &store.User{ID: uid, Username: "o", CreatedAt: time.Now().UTC()}
		if err := p.store.CreateUser(t.Context(), user); err != nil {
			t.Fatal(err)
		}
		key.UserID = &uid
		if _, err := p.gate.Authorize(t.Context(), key, store.AllServers(), time.Time{}, false); err != nil {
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

// hookProxy has an upstream that runs hook during each call, and an authorized
// key of a user.
func hookProxy(t *testing.T, hook func(context.Context)) (*Proxy, *store.Key) {
	t.Helper()
	up := mcp.NewServer(&mcp.Implementation{Name: "up", Version: "1"}, nil)
	up.AddTool(&mcp.Tool{Name: echoToolName, InputSchema: map[string]any{"type": "object"}},
		func(ctx context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			hook(ctx)
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "answer"}}}, nil
		})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return up },
		&mcp.StreamableHTTPOptions{Stateless: true})
	ts := httptest.NewServer(tiedToRequest(h))
	t.Cleanup(ts.Close)
	p, _, key := newTestProxy(t, ts.URL)
	uid := "u_hook"
	if err := p.store.CreateUser(t.Context(), &store.User{ID: uid, Username: "h", CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	key.UserID = &uid
	if _, err := p.gate.Authorize(t.Context(), key, store.AllServers(), time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	return p, key
}

func TestBlockedStoreDoesNotHoldTheResult(t *testing.T) {
	for _, tc := range []struct{ audit, responses bool }{{true, false}, {true, true}, {false, false}} {
		var p *Proxy // set before the first call
		var held *sql.Conn
		var key *store.Key
		p, key = hookProxy(t, func(ctx context.Context) {
			var err error
			if held, err = p.store.DB().Conn(ctx); err != nil {
				t.Error(err)
			}
		})
		p.auditEnabled, p.logResponses, p.recordTimeout = tc.audit, tc.responses, 100*time.Millisecond
		start := time.Now()
		res, err := p.callProxied(t.Context(), key, "echo", echoToolName, toolselect.Call{})
		took := time.Since(start)
		if err != nil || res.IsError || res.Content[0].(*mcp.TextContent).Text != "answer" {
			t.Errorf("%+v: the result was lost: %+v, %v", tc, res, err)
		}
		if took > 5*time.Second {
			t.Errorf("%+v: the result took %v", tc, took)
		}
		if err := held.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCancelledCallIsRecordedOnce(t *testing.T) {
	for _, tc := range []struct{ audit, responses bool }{{true, false}, {true, true}, {false, true}} {
		ctx, cancel := context.WithCancel(t.Context())
		returned := make(chan struct{})
		p, key := hookProxy(t, func(context.Context) {
			cancel()
			<-returned // no answer before the client gave up
		})
		p.auditEnabled, p.logResponses = tc.audit, tc.responses
		res, err := p.callProxied(ctx, key, "echo", echoToolName, toolselect.Call{})
		close(returned)
		if err != nil || !res.IsError {
			t.Fatalf("%+v: a cancelled call gave %+v, %v", tc, res, err)
		}
		entries, err := p.store.ListAuditForUser(t.Context(), *key.UserID, store.AuditQuery{})
		if err != nil {
			t.Fatal(err)
		}
		if want := map[bool]int{true: 1, false: 0}[tc.audit]; len(entries) != want {
			t.Fatalf("%+v: %d entries, want %d", tc, len(entries), want)
		}
		if tc.audit && (entries[0].Outcome != store.AuditFailed || entries[0].Response != nil) {
			t.Errorf("%+v: entry %+v", tc, entries[0])
		}
	}
}

// TestPayloadsAreRecordedAsConfigured checks the intended record of arguments
// and results, in the database and in the service log.
func TestPayloadsAreRecordedAsConfigured(t *testing.T) {
	const argument, result = "ARGUMENT-MARKER", "RESULT-MARKER"
	for name, tc := range map[string]struct{ audit, responses, wantArgument, wantResult bool }{
		"audit off":               {false, false, false, false},
		"audit off, responses on": {false, true, false, false},
		"audit on":                {true, false, true, false},
		"audit on, responses on":  {true, true, true, true},
	} {
		p, _, key := newTestProxy(t, echoUpstream(t).URL)
		p.auditEnabled, p.logResponses = tc.audit, tc.responses
		var logs bytes.Buffer
		p.logger = slog.New(slog.NewJSONHandler(&logs, nil))
		uid := "u_payload"
		if err := p.store.CreateUser(t.Context(), &store.User{ID: uid, Username: "p", CreatedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
		key.UserID = &uid
		p.audit(t.Context(), key, "echo__echo", json.RawMessage(`{"text":"`+argument+`"}`),
			&mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: result}}}, store.AuditSuccess)
		entries, err := p.store.ListAuditForUser(t.Context(), uid, store.AuditQuery{Limit: 10})
		if err != nil {
			t.Fatal(err)
		}
		stored, err := json.Marshal(entries)
		if err != nil {
			t.Fatal(err)
		}
		for where, text := range map[string]string{"database": string(stored), "log": logs.String()} {
			if strings.Contains(text, argument) != tc.wantArgument || strings.Contains(text, result) != tc.wantResult {
				t.Errorf("%s: the %s has arguments %v, results %v", name, where,
					strings.Contains(text, argument), strings.Contains(text, result))
			}
		}
	}
}

func TestAuditedResponseIsTheContentOnly(t *testing.T) {
	const content, structured = "content-marker", "structured-marker"
	res := &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: content}},
		StructuredContent: map[string]any{"value": structured}}
	for _, responses := range []bool{false, true} {
		p, key := hookProxy(t, func(context.Context) {})
		var logs bytes.Buffer
		p.logger, p.logResponses = slog.New(slog.NewJSONHandler(&logs, nil)), responses
		p.audit(t.Context(), key, "echo__"+echoToolName, nil, res, store.AuditSuccess)
		entries, err := p.store.ListAuditForUser(t.Context(), *key.UserID, store.AuditQuery{})
		if err != nil || len(entries) != 1 {
			t.Fatalf("%d entries, %v", len(entries), err)
		}
		var stored string
		if entries[0].Response != nil {
			stored = *entries[0].Response
		}
		for where, text := range map[string]string{"database": stored, "log": logs.String()} {
			if strings.Contains(text, content) != responses || strings.Contains(text, structured) {
				t.Errorf("log_responses %v: the %s has: %s", responses, where, text)
			}
		}
	}
}
