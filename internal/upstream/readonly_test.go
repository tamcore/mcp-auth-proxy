package upstream

import (
	"errors"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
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
