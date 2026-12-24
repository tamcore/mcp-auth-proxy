//go:build e2e

package e2e

import (
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/mxschmitt/playwright-go"
)

func upstreamTools(t *testing.T, sess *mcp.ClientSession) string {
	t.Helper()
	var names []string
	for tool, err := range sess.Tools(t.Context(), nil) {
		must(t, err)
		if tool.Name != authTool {
			names = append(names, tool.Name)
		}
	}
	return strings.Join(names, " ")
}

func uiAddServer(t *testing.T, page playwright.Page, name, url string) {
	t.Helper()
	must(t, page.Locator("#up-name").Fill(name))
	must(t, page.Locator("#up-url").Fill(url))
	must(t, page.Locator("form[action='/portal/upstream'] button").Click())
	must(t, expect.Locator(page.Locator("[data-tools="+name+"]")).ToHaveCount(1))
}

// TestUIOwnServerOverridesAndFallsBack gives a key an own server that has the
// name of a global one, and one without a replacement, then deletes both.
func TestUIOwnServerOverridesAndFallsBack(t *testing.T) {
	const echo, extra = "echo", "extra"
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "bob")
	uiAddServer(t, page, echo, httpMCPUpstream(t))
	uiAddServer(t, page, extra, httpMCPUpstream(t))
	row := func(name string) playwright.Locator {
		return page.GetByTestId("server").Filter(playwright.LocatorFilterOptions{
			Has: page.Locator("[data-tools=" + name + "]")})
	}
	must(t, expect.Locator(row(echo)).ToContainText("Takes precedence over the global server"))
	must(t, page.Locator("[data-tools=echo]").Click())
	must(t, expect.Locator(page.Locator("[data-tools-list] code")).ToHaveCount(1))
	must(t, page.Keyboard().Press("Escape"))

	must(t, page.Locator("#label").Fill("notebook"))
	must(t, page.Locator("form[action='/portal/key'] button[type=submit]").Click())
	token, err := page.GetByTestId("token").TextContent()
	must(t, err)
	sess := e.mcpClient(t, token)
	if got := upstreamTools(t, sess); got != "echo__ping extra__ping" {
		t.Fatalf("with both own servers: %q", got)
	}

	gotoPath(t, page, "/")
	for _, name := range []string{echo, extra} {
		must(t, row(name).Locator("form[action='/portal/upstream/delete'] button").Click())
		must(t, expect.Locator(page.GetByTestId("server-note").Filter(
			playwright.LocatorFilterOptions{HasText: "delete"})).ToHaveCount(map[string]int{echo: 1, extra: 0}[name]))
	}
	if got := upstreamTools(t, sess); got != "echo__echo" {
		t.Fatalf("after the own servers were deleted: %q", got)
	}
	key := page.GetByTestId("key")
	must(t, expect.Locator(key).ToContainText("extra (unavailable)"))
	must(t, key.GetByText("Edit servers").Click())
	must(t, expect.Locator(key.GetByTestId("missing-servers")).ToContainText("Unavailable: extra."))
	must(t, key.GetByText("Save servers").Click())
	must(t, expect.Locator(key).Not().ToContainText("extra"))
}
