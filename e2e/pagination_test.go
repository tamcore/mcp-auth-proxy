//go:build e2e

package e2e

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/mxschmitt/playwright-go"
)

// TestUIAllToolPagesAreListed serves one tool per page; the portal dialog and
// the client must both see every tool once.
func TestUIAllToolPagesAreListed(t *testing.T) {
	srv := mcp.NewServer(&mcp.Implementation{Name: "weather", Version: "dev"}, &mcp.ServerOptions{PageSize: 1})
	for _, name := range []string{"forecast", "rainfall"} {
		srv.AddTool(&mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}},
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{}, nil
			})
	}
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)

	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	must(t, page.Locator("#up-name").Fill("weather"))
	must(t, page.Locator("#up-url").Fill(ts.URL))
	must(t, page.GetByRole("button", playwright.PageGetByRoleOptions{Name: addServerButton}).Click())
	must(t, page.Locator("[data-tools=weather]").Click())
	must(t, expect.Locator(page.Locator("[data-tools-list] code")).ToHaveText([]string{"forecast", "rainfall"}))
	must(t, expect.Locator(page.Locator("[data-tools-status]")).ToHaveText("2 tools"))
	must(t, page.Keyboard().Press("Escape"))

	must(t, page.Locator("#label").Fill("notebook"))
	must(t, page.Locator("form[action='/portal/key'] button[type=submit]").Click())
	token, err := page.GetByTestId("token").TextContent()
	must(t, err)
	sess := e.mcpClient(t, token)
	for range 2 {
		found := map[string]int{}
		for tool, err := range sess.Tools(t.Context(), nil) {
			must(t, err)
			found[tool.Name]++
		}
		if found["weather__forecast"] != 1 || found["weather__rainfall"] != 1 {
			t.Fatalf("published tools %v", found)
		}
	}
}
