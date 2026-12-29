package upstream

import (
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

func TestReadOnlyUsesCurrentSessionAndCatalogue(t *testing.T) {
	const name = "report"
	session := &mcp.ClientSession{}
	read := mcp.Tool{Name: name, Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true}}
	u := &Upstream{session: session, tools: []mcp.Tool{read}}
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
