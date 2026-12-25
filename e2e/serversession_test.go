//go:build e2e

package e2e

import (
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/mxschmitt/playwright-go"
)

const (
	authorizeButton = "Authorize now"
	echoOnly        = "echo only"
	allServers      = "All servers on this key"
	// sessionChoices is the text of the choice for a key of alice.
	sessionChoices = "Choose a server echo only private only All servers on this key"
	privateTool    = "private__echo"
)

func chooseSession(t *testing.T, key playwright.Locator, label string) {
	t.Helper()
	_, err := key.GetByLabel("Authorize for").First().SelectOption(playwright.SelectOptionValues{Labels: &[]string{label}})
	must(t, err)
}

// authorizeNow uses the open controls of a key.
func authorizeNow(t *testing.T, key playwright.Locator, label string) {
	t.Helper()
	chooseSession(t, key, label)
	must(t, button(key, authorizeButton).Click())
}

// wantRuns checks which of the two servers the client can use now.
func wantRuns(t *testing.T, what string, sess *mcp.ClientSession, echo, private bool) {
	t.Helper()
	for tool, want := range map[string]bool{echoTool: echo, privateTool: private} {
		if res := callTool(t, sess, tool, map[string]any{textArg: "hi"}); res.IsError == want {
			t.Errorf("%s: %s runs %t: %q", what, tool, !res.IsError, textOf(res))
		}
	}
}

func TestUIApproveOneServerOrAll(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	failOnPageError(t, page)
	uiAcceptInvite(t, page, logs, "alice")
	sess := e.mcpClient(t, uiNewToken(t, page, "notebook"))
	callTool(t, sess, echoTool, map[string]any{textArg: "hi"})
	gotoPath(t, page, "/")
	card := page.Locator("[data-pending-id]")
	must(t, expect.Locator(card.GetByRole("button").First()).ToHaveText("Approve echo only · 8h"))
	must(t, expect.Locator(card.GetByTestId("approve-all")).ToContainText("every tool of every server of this key"))
	time.Sleep(time.Second) // a click on what has just appeared is held
	must(t, button(card, "Approve echo only · 8h").Click())
	must(t, expect.Locator(page.GetByTestId("session")).ToContainText("echo only"))
	wantRuns(t, "echo approved", sess, true, false) // opens a request for private

	gotoPath(t, page, "/")
	key := page.GetByTestId("key")
	must(t, expect.Locator(key.GetByTestId("key-activity")).ToContainText("echo authorized until"))
	must(t, expect.Locator(key.GetByTestId("key-activity")).ToContainText("calls to other servers need a code"))
	time.Sleep(time.Second)
	must(t, button(card, "Approve all servers · 8h").Click())
	must(t, expect.Locator(page.GetByTestId("session")).ToContainText("All servers of the key"))
	wantRuns(t, "all approved", sess, true, true)

	gotoPath(t, page, "/")
	openManage(t, key)
	sessions := key.GetByTestId("key-sessions").Locator("li")
	must(t, expect.Locator(sessions).ToHaveCount(2))
	chooseSession(t, key, "private only")
	must(t, key.GetByLabel("End the session for all servers").Check())
	must(t, button(key, authorizeButton).Click())
	must(t, expect.Locator(key.GetByTestId("key-activity")).ToContainText("private authorized until"))
	wantRuns(t, "narrowed", sess, true, true)
	openManage(t, key)
	must(t, button(key, "End session for echo").Click())
	must(t, expect.Locator(key.GetByTestId("key-activity")).Not().ToContainText("echo authorized"))
	wantRuns(t, "echo ended", sess, false, true)
	gotoPath(t, page, "/")
	openManage(t, key)
	authorizeNow(t, key, allServers)
	must(t, expect.Locator(key.GetByTestId("key-activity")).ToContainText("all servers authorized until"))
	openManage(t, key)
	must(t, button(key, "End all sessions").Click())
	must(t, expect.Locator(key.GetByTestId("key-activity")).ToContainText("the next call needs a code"))
	wantRuns(t, "all ended", sess, false, false)
}

func TestUIServerSessionsFitAndNeedAChoice(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	sess := e.mcpClient(t, uiNewToken(t, page, "notebook"))
	gotoPath(t, page, "/")
	key := page.GetByTestId("key")
	openManage(t, key)
	posts := countPosts(page)
	must(t, button(key, authorizeButton).Click()) // the browser asks for a choice
	must(t, expect.Locator(key.GetByLabel("Authorize for").First()).ToBeFocused())
	if n := posts.Load(); n != 0 {
		t.Errorf("%d requests without a choice", n)
	}
	authorizeNow(t, key, echoOnly)
	must(t, expect.Locator(key.GetByTestId("key-activity")).ToContainText("echo authorized until"))
	callTool(t, sess, privateTool, map[string]any{textArg: "hi"})
	gotoPath(t, page, "/")
	openManage(t, key)
	for _, scheme := range []*playwright.ColorScheme{playwright.ColorSchemeLight, playwright.ColorSchemeDark} {
		must(t, page.EmulateMedia(playwright.PageEmulateMediaOptions{ColorScheme: scheme}))
		wantContrast(t, "session", key.GetByTestId("key-sessions").Locator("strong"))
		wantContrast(t, "all servers", page.GetByTestId("approve-all").Locator("p"))
		for _, width := range []int{320, 768, 1280} {
			must(t, page.SetViewportSize(width, 900))
			wantAllInSight(t, page, "sessions")
		}
	}
	if missed := missedControls(t, page); len(missed) != 0 {
		t.Errorf("no visible focus on %q", missed)
	}
}
