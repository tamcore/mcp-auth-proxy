package mcpserver

import (
	"cmp"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// namespaced returns the definition that a key's client sees for an upstream
// tool: name, title, description, both schemas and the behavior hints. The
// name and the title carry the upstream's name, so one upstream cannot pose as
// another. Everything here is the upstream's own claim and never decides
// access. _meta and icons are left out: _meta has no meaning beyond the
// upstream, and icons make the client load addresses of the upstream's choice.
func namespaced(upstreamName string, t *mcp.Tool) *mcp.Tool {
	out := &mcp.Tool{
		Name:        upstreamName + NamespaceSep + t.Name,
		Title:       t.Title,
		Description: t.Description,
		InputSchema: t.InputSchema,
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
