package mcpserver

import (
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// TestAuthToolNamesTheWait calls auth after the only request was used up.
func TestAuthToolNamesTheWait(t *testing.T) {
	p, notifier, key := newTestProxy(t, echoUpstream(t).URL)
	if _, err := p.gate.Block(t.Context(), key, echoTool(t, p, key)); err != nil {
		t.Fatal(err)
	}
	code := notifier.last().PendingOTP
	auth := func(otp string) string {
		t.Helper()
		res, err := p.callAuth(t.Context(), key, otp)
		if err != nil || !res.IsError {
			t.Fatalf("auth: %+v, %v", res, err)
		}
		return res.Content[0].(*mcp.TextContent).Text
	}
	for range 3 {
		auth("wrong")
	}
	waiting, err := p.store.KeyByID(t.Context(), key.ID)
	if err != nil || waiting.CodeWaitUntil == nil {
		t.Fatalf("the key does not wait: %v", err)
	}
	if text := auth(code); !strings.Contains(text, "too many wrong one-time codes") ||
		!strings.Contains(text, waiting.CodeWaitUntil.UTC().Format(time.RFC3339)) {
		t.Errorf("during the wait: %q", text)
	}
	assertWaiting := func() {
		t.Helper()
		assertAuthEvent(t, p, key.Label, "waiting")
	}
	assertWaiting()

	over := store.FormatTime(waiting.CodeWaitUntil.Add(-time.Hour)) // the clock of the gate stands still
	if _, err := p.store.DB().ExecContext(t.Context(), `UPDATE keys SET code_wait_until = ?`, over); err != nil {
		t.Fatal(err)
	}
	if text := auth(code); !strings.Contains(text, "No pending authorization request") {
		t.Errorf("after the wait: %q", text)
	}
	assertWaiting()
}
