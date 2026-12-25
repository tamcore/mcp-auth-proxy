package mcpserver

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestStoreFailureKeepsTheCodeUsable(t *testing.T) {
	p, notifier, key := newTestProxy(t, echoUpstream(t).URL)
	var logs bytes.Buffer
	p.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	if _, err := p.gate.Block(t.Context(), key, echoTool(t, p, key)); err != nil {
		t.Fatal(err)
	}
	code := notifier.last().PendingOTP
	for range 2 { // leaves one of three attempts
		if res, err := p.callAuth(t.Context(), key, "wrong"); err != nil || !res.IsError {
			t.Fatalf("a wrong code: %v", err)
		}
	}
	for _, table := range []string{"challenges", "sessions"} { // reading the request, storing the session
		logs.Reset()
		rename(t, p, table, table+"_off")
		res, err := p.callAuth(t.Context(), key, code)
		if err != nil || !res.IsError {
			t.Fatalf("without %s: access is open, or %v", table, err)
		}
		if text, ok := res.Content[0].(*mcp.TextContent); !ok || !strings.Contains(text.Text, "again with the same code") {
			t.Errorf("without %s the client is not told to try again", table)
		}
		if log := logs.String(); !strings.Contains(log, "check one-time code") || strings.Contains(log, code) {
			t.Errorf("without %s, the log lacks the failure or has the code", table)
		}
		rename(t, p, table+"_off", table)
		if _, ok := p.gate.Check(t.Context(), key.ID, echoTool(t, p, key)); ok {
			t.Errorf("without %s the key got a session", table)
		}
	}
	if res, err := p.callAuth(t.Context(), key, code); err != nil || res.IsError {
		t.Errorf("the same code after the repair: %v", err)
	}
}

func rename(t *testing.T, p *Proxy, from, to string) {
	t.Helper()
	if _, err := p.store.DB().ExecContext(t.Context(), "ALTER TABLE "+from+" RENAME TO "+to); err != nil {
		t.Fatal(err)
	}
}
