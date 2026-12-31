package mcpserver

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
)

// addUpstreamTools adds the tools of one upstream. A tool that the SDK refuses
// is left out, so it does not take the others away.
func (p *Proxy) addUpstreamTools(srv *mcp.Server, key *store.Key, name string, tools []mcp.Tool) {
	for _, tool := range tools {
		call := func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return p.callProxied(ctx, key, name, tool.Name,
				toolselect.Call{Arguments: req.Params.Arguments, Schema: tool.InputSchema,
					ReadOnly: tool.Annotations != nil && tool.Annotations.ReadOnlyHint})
		}
		if err := addTool(srv, namespaced(name, &tool), call); err != nil {
			p.logger.Warn("upstream tool left out", "key", key.ID, "upstream", name, "tool", tool.Name, "error", err)
		}
	}
}

var errToolRefused = errors.New("mcpserver: the definition of the tool is not valid")

// addTool turns the panic of the SDK about a bad definition into an error. The
// panic value can contain parts of the schema, so it is not used.
func addTool(srv *mcp.Server, tool *mcp.Tool, call mcp.ToolHandler) (err error) {
	defer func() {
		if recover() != nil {
			err = errToolRefused
		}
	}()
	srv.AddTool(tool, call)
	return nil
}

// namespaced returns the definition that a key's client sees for an upstream
// tool: name, title, description, both schemas and the behavior hints. The
// name and the title carry the upstream's name, so one upstream cannot pose as
// another. A read-only schedule relies on the upstream's explicit hint, which
// is checked again before dispatch. _meta has no meaning beyond the
// upstream, and icons make the client load addresses of the upstream's choice.
func namespaced(upstreamName string, t *mcp.Tool) *mcp.Tool {
	out := &mcp.Tool{
		Name:        upstreamName + NamespaceSep + t.Name,
		Title:       t.Title,
		Description: t.Description,
		InputSchema: t.InputSchema,
	}
	if schema, ok := t.InputSchema.(map[string]any); t.InputSchema == nil || (ok && len(schema) == 0) {
		out.InputSchema = json.RawMessage(`{"type":"object"}`) // a tool without a schema takes no arguments
	}
	if schema, ok := t.OutputSchema.(map[string]any); ok {
		out.OutputSchema = schema
	}
	if t.Annotations != nil {
		hints := *t.Annotations
		out.Title = cmp.Or(t.Title, hints.Title)
		hints.Title = "" // the title above comes first for clients
		out.Annotations = &hints
	}
	if out.Title != "" {
		out.Title = upstreamName + ": " + out.Title
	}
	return out
}
