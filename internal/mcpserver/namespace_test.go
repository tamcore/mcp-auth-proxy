package mcpserver

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const richTool, plainTool, quietTool = "rich", "plain", "quiet"

// metadataUpstream serves one tool with every optional field and one without.
func metadataUpstream(t *testing.T) string {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "up", Version: "1"}, nil)
	object := json.RawMessage(`{"type":"object"}`)
	answer := func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "21"}},
			StructuredContent: map[string]any{"celsius": 21, "tags": []any{"a", nil}}}, nil
	}
	yes := true
	srv.AddTool(&mcp.Tool{
		Meta: mcp.Meta{"internal": "x"}, Name: richTool, Title: "Forecast", Description: "d",
		InputSchema:  json.RawMessage(`{"type":"object","properties":{"q":{"type":"string"}}}`),
		OutputSchema: json.RawMessage(`{"type":"object","required":["celsius"],"properties":{"celsius":{"type":"integer"}}}`),
		Annotations:  &mcp.ToolAnnotations{ReadOnlyHint: true, IdempotentHint: true, OpenWorldHint: &yes, Title: "old title"},
		Icons:        []mcp.Icon{{Source: "https://icons.example/x.png"}},
	}, answer)
	srv.AddTool(&mcp.Tool{Name: plainTool, InputSchema: object}, answer)
	srv.AddTool(&mcp.Tool{Name: quietTool, InputSchema: object,
		Annotations: &mcp.ToolAnnotations{Title: "Only a hint title", DestructiveHint: &yes}}, answer)
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)
	return ts.URL
}

func toolsByName(t *testing.T, sess *mcp.ClientSession) map[string]*mcp.Tool {
	t.Helper()
	res, err := sess.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*mcp.Tool{}
	for _, tool := range res.Tools {
		out[tool.Name] = tool
	}
	return out
}

func TestNamespacedToolsKeepTheSupportedMetadata(t *testing.T) {
	p, _, key := newTestProxy(t, metadataUpstream(t))
	u, err := p.pool.Get("echo")
	if err != nil {
		t.Fatal(err)
	}
	tools, err := u.Tools(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	srv, err := p.ServerFor(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	seen := toolsByName(t, connectClient(t, srv))
	titles := map[string]string{richTool: "echo: Forecast", plainTool: "", quietTool: "echo: Only a hint title"}
	for _, up := range tools {
		got := seen["echo__"+up.Name]
		if got == nil {
			t.Fatalf("%s is missing", up.Name)
		}
		if got.Title != titles[up.Name] || got.Description != up.Description {
			t.Errorf("%s: title %q, description %q", up.Name, got.Title, got.Description)
		}
		if !reflect.DeepEqual(got.InputSchema, up.InputSchema) || !reflect.DeepEqual(got.OutputSchema, up.OutputSchema) {
			t.Errorf("%s: schemas differ from the upstream's", up.Name)
		}
		if got.Meta != nil || got.Icons != nil {
			t.Errorf("%s: _meta or icons were passed on", up.Name)
		}
		want := up.Annotations
		if want != nil {
			hints := *want
			hints.Title = ""
			want = &hints
		}
		if !reflect.DeepEqual(got.Annotations, want) {
			t.Errorf("%s: hints %+v, want %+v", up.Name, got.Annotations, want)
		}
	}
}

func TestHintsNeverOpenTheGate(t *testing.T) {
	p, ntf, key := newTestProxy(t, metadataUpstream(t))
	srv, err := p.ServerFor(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	sess := connectClient(t, srv)
	for _, name := range []string{richTool, plainTool, quietTool} {
		if msg, isErr := callText(t, sess, "echo__"+name, map[string]any{}); !isErr ||
			!strings.Contains(msg, "requires a one-time code") {
			t.Errorf("%s ran without a code: %q", name, msg)
		}
	}
	if ntf.last() == nil {
		t.Fatal("no challenge was sent")
	}
}

func TestStructuredResultsPassThrough(t *testing.T) {
	p, _, key := newTestProxy(t, metadataUpstream(t))
	if _, err := p.gate.Authorize(t.Context(), key, store.AllServers(), time.Time{}, false); err != nil {
		t.Fatal(err)
	}
	srv, err := p.ServerFor(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	res, err := connectClient(t, srv).CallTool(t.Context(), &mcp.CallToolParams{Name: "echo__" + richTool})
	if err != nil {
		t.Fatal(err)
	}
	got, err := json.Marshal(res.StructuredContent)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != `{"celsius":21,"tags":["a",null]}` || res.IsError || len(res.Content) != 1 {
		t.Fatalf("result: %s, %d content parts, error %v", got, len(res.Content), res.IsError)
	}
}
