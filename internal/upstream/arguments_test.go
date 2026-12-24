package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
)

// recordingUpstream serves one tool and sends the raw arguments it receives.
func recordingUpstream(t *testing.T) (*Upstream, <-chan string) {
	t.Helper()
	got := make(chan string, 1)
	srv := mcp.NewServer(&mcp.Implementation{Name: "up", Version: "1"}, nil)
	srv.AddTool(&mcp.Tool{Name: "record", InputSchema: map[string]any{"type": "object"}},
		func(_ context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			got <- string(req.Params.Arguments)
			return &mcp.CallToolResult{}, nil
		})
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)
	u := NewFromConfig(config.UpstreamConfig{Name: "up", URL: ts.URL}, nil, nil, nil)
	t.Cleanup(func() { _ = u.Close() })
	return u, got
}

func TestCallForwardsArgumentsUnchanged(t *testing.T) {
	u, got := recordingUpstream(t)
	for name, args := range map[string]string{
		"integer above 2^53":   `{"id":9007199254740993}`,
		"int64 minimum":        `{"id":-9223372036854775808}`,
		"nested arrays":        `{"a":[[9007199254740993],{"b":[-9007199254740993]}]}`,
		"decimals":             `{"a":0.1234567890123456789,"b":1.0,"c":1e2}`,
		"null and other types": `{"a":null,"b":"1","c":true}`,
		"empty object":         `{}`,
		"no arguments":         ``,
		"null arguments":       `null`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := u.Call(t.Context(), "record", json.RawMessage(args)); err != nil {
				t.Fatal(err)
			}
			var compact bytes.Buffer
			if err := json.Compact(&compact, []byte(<-got)); err != nil {
				t.Fatal(err)
			}
			want := args
			if want == "" || want == "null" {
				want = "{}"
			}
			if compact.String() != want {
				t.Fatalf("upstream received %s, want %s", compact.String(), want)
			}
		})
	}
}

func TestCallRejectsArgumentsThatAreNoObject(t *testing.T) {
	u, got := recordingUpstream(t)
	for _, args := range []string{`[1]`, `"x"`, `1`, `{"a":`} {
		if _, err := u.Call(t.Context(), "record", json.RawMessage(args)); err == nil {
			t.Errorf("%s: want an error", args)
		}
	}
	if len(got) != 0 {
		t.Fatal("invalid arguments reached the upstream")
	}
}
