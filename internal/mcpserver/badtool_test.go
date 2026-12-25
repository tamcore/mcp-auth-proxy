package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

func TestBadToolDefinitionDoesNotTakeTheOthersAway(t *testing.T) {
	const marker = "SENTINEL"
	object := json.RawMessage(`{"type":"object"}`)
	p, _, key := newTestProxy(t, "")
	address := echoUpstream(t).URL
	p.pool = upstream.NewPool(identified(config.UpstreamConfig{Name: echoToolName, URL: address},
		config.UpstreamConfig{Name: "spare", URL: address}),
		p.store, nil, p.logger)
	key.Upstreams = []string{echoToolName, "spare"}
	var logs bytes.Buffer
	p.logger = slog.New(slog.NewJSONHandler(&logs, nil))
	list := p.list
	p.list = func(ctx context.Context, owner *store.User, name string) discovered {
		d := list(ctx, owner, name)
		if name == echoToolName {
			d.tools = slices.Concat([]mcp.Tool{
				{Name: "any-of", InputSchema: map[string]any{"anyOf": []any{object}}},
				{Name: "wrong-type", InputSchema: json.RawMessage(`{"type":"` + marker + `"}`)},
				{Name: "no-object", InputSchema: marker},
				{Name: "without-schema"},
				{Name: "empty", InputSchema: map[string]any{}},
				{Name: "bad-output", InputSchema: object, OutputSchema: marker},
			}, d.tools)
		}
		return d
	}
	srv, err := p.ServerFor(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	sess := connectClient(t, srv)
	want := []string{"auth", "echo__bad-output", "echo__echo", "echo__empty", "echo__without-schema", "spare__echo"}
	if got := slices.Sorted(maps.Keys(toolsByName(t, sess))); !slices.Equal(got, want) {
		t.Errorf("tools %q, want %q", got, want)
	}
	for _, name := range []string{"any-of", "wrong-type", "no-object"} {
		if n := strings.Count(logs.String(), `"tool":"`+name+`"`); n != 1 {
			t.Errorf("the log names %s %d times", name, n)
		}
	}
	if strings.Contains(logs.String(), marker) {
		t.Error("the log has a part of a schema")
	}
	if _, err := p.gate.Authorize(t.Context(), key, store.AllServers(), time.Now().Add(time.Hour), false); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"echo__echo", "spare__echo"} {
		if text, failed := callText(t, sess, name, map[string]any{"text": "hi"}); failed || text != "echo: hi" {
			t.Errorf("%s answered %q", name, text)
		}
	}
}
