package upstream

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
)

func TestReadOnlyUsesCurrentSessionAndCatalogue(t *testing.T) {
	const name = "report"
	session := &mcp.ClientSession{}
	read := mcp.Tool{Name: name, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}
	u := &Upstream{session: session, tools: []mcp.Tool{read}, toolsAt: time.Now()}
	if !u.readOnly(session, name) || u.readOnly(session, "other") || u.readOnly(&mcp.ClientSession{}, name) {
		t.Fatal("the hint must be for the exact tool and session")
	}
	// A background check can replace the catalogue without a reconnect.
	for _, tools := range [][]mcp.Tool{
		nil,
		{{Name: name}},
		{{Name: name, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: false}}},
		{read, {Name: name}},
	} {
		u.tools = tools
		if u.readOnly(session, name) {
			t.Errorf("a missing or conflicting hint qualified after refresh: %+v", tools)
		}
	}
}

func TestReadOnlyRequiresDiscoveryAfterSessionLoss(t *testing.T) {
	s, u, _ := newSessionless(t)
	sess, _, err := u.current()
	if err != nil {
		t.Fatal(err)
	}
	u.drop(sess)
	s.down.Store(true)
	if _, err := u.Call(RequireReadOnly(t.Context()), "a", nil); !errors.Is(err, ErrReadOnlyChanged) {
		t.Fatalf("no hint could be confirmed: %v", err)
	}
}

// Deliberately ignore cancellation, including during SDK session cleanup.
type stalledConnect struct{}

func (stalledConnect) RoundTrip(*http.Request) (*http.Response, error) {
	time.Sleep(time.Minute)
	rec := httptest.NewRecorder()
	rec.WriteHeader(http.StatusBadGateway)
	return rec.Result(), nil
}

func TestReadOnlyBoundsSessionWait(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		tr := &http.Transport{}
		tr.RegisterProtocol("http", stalledConnect{})
		u := NewFromConfig(config.UpstreamConfig{Name: "up", URL: "http://up/"}, nil, &http.Client{Transport: tr}, nil)
		t.Cleanup(func() { _ = u.Close() })
		start := time.Now()
		_, err := u.Call(RequireReadOnly(t.Context()), "a", nil)
		if !errors.Is(err, ErrReadOnlyChanged) || time.Since(start) > toolsCheckTime {
			t.Errorf("waited %v for discovery: %v", time.Since(start), err)
		}
		time.Sleep(2 * time.Minute) // let the transport finish
	})
}

func TestReadOnlyDropsDeadStdioSession(t *testing.T) {
	u, logs := newStdio(t, modeServe)
	pid := childPID(t, u)
	u.mu.Lock()
	sess := u.session
	u.toolsAt = time.Time{}
	u.mu.Unlock()
	if err := sess.Close(); err != nil {
		t.Fatal(err)
	}
	gen := u.Generation()
	if _, err := u.Call(RequireReadOnly(t.Context()), toolPID, nil); !errors.Is(err, ErrReadOnlyChanged) {
		t.Fatal(err)
	}
	if u.Generation() == gen || childPID(t, u) == pid {
		t.Fatalf("dead session kept after failed discovery: %s", logs.Bytes())
	}
}

func TestReadOnlyChecksStalledStdioAfterCancellation(t *testing.T) {
	u, _ := newStdio(t, modeServe)
	u.pingTimeout = 200 * time.Millisecond
	pid := childPID(t, u)
	suspend(t, pid)
	u.mu.Lock()
	hung := u.child
	u.toolsAt = time.Time{}
	u.mu.Unlock()
	ctx, cancel := context.WithTimeout(RequireReadOnly(t.Context()), 100*time.Millisecond)
	defer cancel()
	if _, err := u.Call(ctx, toolPID, nil); !errors.Is(err, ErrReadOnlyChanged) {
		t.Fatal(err)
	}
	select {
	case <-hung.gone:
		wantGone(t, pid)
	case <-time.After(5 * time.Second):
		t.Fatal("stalled process was not replaced")
	}
}
