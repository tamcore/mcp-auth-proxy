package mcpserver

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strconv"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
)

// namedUpstream answers its tool with name, after hold if that is not nil.
func namedUpstream(t *testing.T, name string, started chan<- struct{}, hold <-chan struct{}) string {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: name, Version: "1"}, nil)
	mcp.AddTool(srv, &mcp.Tool{Name: echoToolName},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			if hold != nil {
				close(started)
				<-hold
			}
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: name}}}, nil, nil
		})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)
	return ts.URL
}

// replaceOwn gives the owner's server another address, as the portal does.
func replaceOwn(t *testing.T, p *Proxy, address string) {
	t.Helper()
	if err := p.store.DeleteUserUpstream(t.Context(), ownerID, ownUpstreamID); err != nil {
		t.Error(err)
	}
	own := &store.UserUpstream{ID: ownUpstreamID, UserID: ownerID, Name: mineName, URL: address, CreatedAt: time.Now()}
	if err := p.store.CreateUserUpstream(t.Context(), own); err != nil {
		t.Error(err)
	}
	p.ForgetUser(ownerID)
}

func TestChangeOfServersDoesNotWaitForACall(t *testing.T) {
	const wait = 5 * time.Second
	p, _, _ := newTestProxy(t, echoUpstream(t).URL)
	key := seedOwnUpstream(t, p)
	key.Kind, key.SecretHash, key.CreatedAt = store.KeyKindStatic, "hash", time.Now()
	if err := p.store.CreateKey(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	if _, err := p.gate.Authorize(t.Context(), key, store.AllServers(), time.Now().Add(time.Hour), false); err != nil {
		t.Fatal(err)
	}
	started, hold := make(chan struct{}), make(chan struct{})
	call := func() string {
		res, err := p.callProxied(t.Context(), key, mineName, echoToolName, toolselect.Call{})
		if err != nil || res.IsError {
			t.Errorf("call: %+v, %v", res, err)
			return ""
		}
		return res.Content[0].(*mcp.TextContent).Text
	}
	replaceOwn(t, p, namedUpstream(t, "first", started, hold))
	running := make(chan string, 1)
	go func() { running <- call() }()
	<-started
	changed := make(chan struct{})
	go func() { replaceOwn(t, p, namedUpstream(t, "second", nil, nil)); close(changed) }()
	select {
	case <-changed:
	case <-time.After(wait):
		t.Error("the change waits for the running call")
	}
	if got := call(); got != "second" {
		t.Errorf("the next call was answered by %q", got)
	}
	close(hold)
	select {
	case got := <-running:
		if got != "first" {
			t.Errorf("the running call was answered by %q", got)
		}
	case <-time.After(wait):
		t.Error("the running call does not end")
	}
}

const childFlag, endingTime = "stdio-child", 500 * time.Millisecond

// TestStdioChild is not a test: it is the server that the next test starts. It
// needs some time to end.
func TestStdioChild(t *testing.T) {
	if !slices.Contains(os.Args, childFlag) {
		t.Skip("only runs as a child process")
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: "child", Version: "1"}, nil)
	mcp.AddTool(srv, &mcp.Tool{Name: "pid"},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: strconv.Itoa(os.Getpid())}}}, nil, nil
		})
	_ = srv.Run(context.Background(), &mcp.StdioTransport{})
	time.Sleep(endingTime)
	os.Exit(0)
}

func TestStopWaitsForAForgottenProcess(t *testing.T) {
	p, _, _ := newTestProxy(t, "")
	owner := ownerID
	if err := p.store.CreateUser(t.Context(), &store.User{ID: owner, Username: "a", Admin: true,
		CreatedAt: time.Now()}); err != nil {
		t.Fatal(err)
	}
	own := &store.UserUpstream{ID: ownUpstreamID, UserID: owner, Name: mineName, CreatedAt: time.Now(),
		Command: []string{os.Args[0], "-test.run=^TestStdioChild$", childFlag}}
	if err := p.store.CreateUserUpstream(t.Context(), own); err != nil {
		t.Fatal(err)
	}
	u, err := resolveKeyUpstream(t.Context(), p, &store.Key{ID: "k_child", UserID: &owner}, mineName)
	if err != nil {
		t.Fatal(err)
	}
	res, err := u.Call(t.Context(), "pid", nil)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(res.Content[0].(*mcp.TextContent).Text)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	p.ForgetUser(owner)
	if took := time.Since(start); took >= endingTime {
		t.Errorf("the change waited %v for the old process", took)
	}
	p.Stop()
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("process %d runs after Stop: %v", pid, err)
	}
}
