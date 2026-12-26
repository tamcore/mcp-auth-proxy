//go:build e2e

package e2e

import (
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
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
		confirmAction(t, row(name), deleteButton)
		must(t, expect.Locator(page.GetByTestId("server-note").Filter(
			playwright.LocatorFilterOptions{HasText: "delete"})).ToHaveCount(map[string]int{echo: 1, extra: 0}[name]))
	}
	if got := upstreamTools(t, sess); got != "echo__echo" {
		t.Fatalf("after the own servers were deleted: %q", got)
	}
	key := page.GetByTestId("key")
	must(t, expect.Locator(key).ToContainText("extra (unavailable)"))
	openManage(t, key)
	must(t, key.GetByText("Edit servers").Click())
	must(t, expect.Locator(key.GetByTestId("missing-servers")).ToContainText("Unavailable: extra."))
	must(t, key.GetByText("Save servers").Click())
	must(t, expect.Locator(key).Not().ToContainText("extra"))
}

// TestUIServerChoiceByKeyboardOnPhoneAndDesktop selects servers of a key with
// the keyboard beside an override and a server that does not answer any more.
func TestUIServerChoiceByKeyboardOnPhoneAndDesktop(t *testing.T) {
	const override, gone = "echo", "gone"
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "bob")
	uiAddServer(t, page, override, httpMCPUpstream(t))
	stopping := httptest.NewServer(httputil.NewSingleHostReverseProxy(mustURL(t, httpMCPUpstream(t))))
	uiAddServer(t, page, gone, stopping.URL)
	stopping.Close()
	must(t, page.Locator("#label").Fill("notebook"))
	must(t, page.Locator("form[action='/portal/key'] button[type=submit]").Click())
	key := page.GetByTestId("key")
	badge := func(name string) playwright.Locator {
		return key.Locator("span.badge", playwright.LocatorLocatorOptions{HasText: name})
	}
	for _, width := range []int{375, 1280} {
		must(t, page.SetViewportSize(width, 800))
		gotoPath(t, page, "/")
		for _, want := range []int{0, 1} { // off, then on again
			must(t, key.GetByTestId("manage").Locator("> summary").Focus())
			must(t, page.Keyboard().Press("Enter"))
			must(t, key.GetByText("Edit servers").Focus())
			must(t, page.Keyboard().Press("Enter"))
			box := key.Locator("input[name=upstream][value=" + gone + "]")
			must(t, box.Focus())
			must(t, page.Keyboard().Press("Space"))
			must(t, key.GetByText("Save servers").Focus())
			must(t, page.Keyboard().Press("Enter"))
			must(t, expect.Locator(badge(gone)).ToHaveCount(want))
			must(t, expect.Locator(badge(override)).ToHaveCount(1))
		}
		must(t, page.Locator("[data-tools="+gone+"]").Focus())
		must(t, page.Keyboard().Press("Enter"))
		must(t, expect.Locator(page.Locator("[data-tools-status]")).ToHaveText("Could not reach "+gone+"."))
		must(t, page.Keyboard().Press("Escape"))
		must(t, expect.Locator(page.GetByTestId("server-note").First()).ToContainText("your keys use the global one"))
		fits, err := page.Evaluate("() => document.documentElement.scrollWidth <= document.documentElement.clientWidth")
		must(t, err)
		if fits != true {
			t.Errorf("the page scrolls sideways at %dpx", width)
		}
	}
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	must(t, err)
	return u
}

func TestUIEditServerURLOnPhone(t *testing.T) {
	old := httpMCPUpstream(t)
	page, clients := forgePortal(t, playwright.BrowserNewContextOptions{}, old, "laptop")
	if got := upstreamTools(t, clients[0]); !strings.Contains(got, "github__ping") {
		t.Fatalf("before edit: %q", got)
	}
	must(t, page.SetViewportSize(375, 800))
	gotoPath(t, page, "/")
	row := page.GetByTestId("server").Filter(playwright.LocatorFilterOptions{Has: page.Locator("[data-tools=github]")})
	must(t, row.GetByText("Edit URL").Click())
	address := row.Locator("input[name=url]")
	must(t, expect.Locator(address).ToHaveValue(old))
	must(t, address.Fill("http://127.0.0.1:1/mcp"))
	must(t, row.GetByText("Save URL").Click())
	must(t, expect.Locator(address).ToBeFocused())
	must(t, expect.Locator(row.Locator("#form-error")).ToContainText("MCP server"))
	fits, err := page.Evaluate("() => document.documentElement.scrollWidth <= document.documentElement.clientWidth")
	must(t, err)
	if fits != true {
		t.Fatal("the open URL editor scrolls sideways")
	}
	next := forgeUpstream(t)
	must(t, address.Fill(next))
	must(t, row.GetByText("Save URL").Click())
	must(t, expect.Locator(row.Locator("code")).ToHaveText(next))
	if got := upstreamTools(t, clients[0]); !strings.Contains(got, "github__"+searchTool) ||
		strings.Contains(got, "github__ping") {
		t.Fatalf("same client after edit: %q", got)
	}
}

func moveForge(t *testing.T, page playwright.Page) {
	t.Helper()
	next := forgeUpstream(t)
	row := page.GetByTestId("server").Filter(playwright.LocatorFilterOptions{Has: page.Locator("[data-tools=github]")})
	must(t, row.GetByText("Edit URL").Click())
	must(t, row.Locator("input[name=url]").Fill(next))
	must(t, row.GetByText("Save URL").Click())
	must(t, expect.Locator(row.Locator("code")).ToHaveText(next))
}

// Two connected clients use different grants on the same GitHub server.
func TestUIEditServerURLKeepsSessionAndWhitelist(t *testing.T) {
	page, clients := whitelistPortal(t, playwright.BrowserNewContextOptions{}, "ChatGPT", "Cursor")
	openRuleForm(t, page)
	must(t, checkbox(page, forgeServer+"__"+searchTool).Check())
	must(t, page.Locator("[data-rule-save]").Click())
	must(t, expect.Locator(ruleRow(page, digestName)).ToBeVisible())
	gotoPath(t, page, "/")
	key := page.GetByTestId("key").Filter(playwright.LocatorFilterOptions{HasText: "Cursor"})
	openManage(t, key)
	authorizeNow(t, key, "github only")
	must(t, expect.Locator(key.GetByTestId("key-activity")).ToContainText("github authorized until"))
	end := sessionEnd(t, key, forgeServer)
	forgeCall(t, clients[0], searchTool, true)
	forgeCall(t, clients[1], writeTool, true)

	moveForge(t, page)
	forgeCall(t, clients[0], searchTool, true)
	forgeCall(t, clients[1], writeTool, true)
	forgeCall(t, clients[0], writeTool, false)
	if !sessionEnd(t, key, forgeServer).Equal(end) {
		t.Error("the move changed the session expiry")
	}
}

func TestUIEditServerURLRetiresPendingRequest(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	uiSetPushTarget(t, e, page)
	uiAddServer(t, page, forgeServer, forgeUpstream(t))
	sess := e.mcpClient(t, uiNewToken(t, page, "laptop"))
	forgeCall(t, sess, searchTool, false)
	e.ntfy.waitFor(t, 1)
	stale := actionURL(t, e.ntfy, "Approve")
	gotoPath(t, page, "/")
	must(t, expect.Locator(page.GetByTestId("pending")).ToHaveCount(1))
	moveForge(t, page)
	must(t, expect.Locator(page.GetByTestId("pending")).ToHaveCount(0))
	resp, err := e.client.Post(stale, "", nil)
	must(t, err)
	_ = resp.Body.Close()
	if resp.StatusCode != 410 {
		t.Fatalf("old approval: status %d, want 410", resp.StatusCode)
	}
	forgeCall(t, sess, searchTool, false)
	e.ntfy.waitFor(t, 2)
	if actionURL(t, e.ntfy, "Approve") == stale {
		t.Error("the next call reused the old request")
	}
}
