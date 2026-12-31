//go:build e2e

package e2e

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/mxschmitt/playwright-go"
)

const (
	whitelistPath = "/portal/whitelist"
	alwaysAllow   = "Always allow"
	addRule       = "Add rule"
	saveRule      = "Save changes"
	removeRule    = "Remove"
	viewRule      = "View rule"
	digestName    = "GitHub digest"
	searchTool    = "search_repositories"
	issuesTool    = "list_issues"
	pullsTool     = "list_pull_requests"
	writeTool     = "issue_write"
	issueReadTool = "issue_read"
	forgeServer   = "github"
)

func forgeUpstream(t *testing.T) string {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: forgeServer, Version: "1"}, nil)
	for _, name := range []string{searchTool, issuesTool, pullsTool, issueReadTool, writeTool} {
		mcp.AddTool(srv, &mcp.Tool{Name: name},
			func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ran " + name}}}, nil, nil
			})
	}
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)
	return ts.URL
}

// whitelistPortal logs alice in with the server github and one key per label.
func whitelistPortal(t *testing.T, opts playwright.BrowserNewContextOptions,
	labels ...string) (page playwright.Page, clients []*mcp.ClientSession) {
	t.Helper()
	return forgePortal(t, opts, forgeUpstream(t), labels...)
}

// forgePortal is whitelistPortal with another server behind the name github.
func forgePortal(t *testing.T, opts playwright.BrowserNewContextOptions, url string,
	labels ...string) (page playwright.Page, clients []*mcp.ClientSession) {
	t.Helper()
	e, logs := startMultiUserEnv(t)
	page = newPage(t, e, opts)
	uiAcceptInvite(t, page, logs, "alice")
	uiAddServer(t, page, forgeServer, url)
	for _, label := range labels {
		clients = append(clients, e.mcpClient(t, uiNewToken(t, page, label)))
	}
	return page, clients
}

func forgeCall(t *testing.T, sess *mcp.ClientSession, tool string, runs bool) {
	t.Helper()
	res := callTool(t, sess, forgeServer+"__"+tool, map[string]any{})
	if got := textOf(res); (got == "ran "+tool) != runs || runs == strings.Contains(got, "one-time code") {
		t.Errorf("%s, runs %v: %q", tool, runs, got)
	}
}

func ruleRow(page playwright.Page, name string) playwright.Locator {
	return page.GetByTestId("rule").Filter(playwright.LocatorFilterOptions{
		Has: page.GetByRole("heading", playwright.PageGetByRoleOptions{Name: name, Exact: playwright.Bool(true)})})
}

func checkbox(page playwright.Page, name string) playwright.Locator {
	return page.GetByRole("checkbox", playwright.PageGetByRoleOptions{Name: name})
}

func fillDigest(t *testing.T, page playwright.Page) {
	t.Helper()
	gotoPath(t, page, whitelistPath)
	must(t, expect.Locator(page.GetByTestId("no-rules")).ToBeVisible())
	must(t, page.GetByRole("link", playwright.PageGetByRoleOptions{Name: addRule}).Click())
	must(t, expect.Locator(page.Locator("#rule-name")).ToBeFocused())
	must(t, page.Locator("#rule-name").Fill(digestName))
	save, summary := page.Locator("[data-rule-save]"), page.Locator("[data-rule-summary]")
	must(t, expect.Locator(save).ToBeDisabled())
	must(t, expect.Locator(summary).ToHaveText("Choose at least one client."))
	must(t, checkbox(page, "ChatGPT").Check())
	must(t, expect.Locator(summary).ToHaveText("Choose at least one tool."))
	must(t, checkbox(page, "Claude Code").Check())

	search, only := page.Locator("[data-rule-search]"), page.Locator("[data-rule-only]")
	write := checkbox(page, forgeServer+"__"+writeTool)
	must(t, checkbox(page, forgeServer+"__"+searchTool).Check())
	must(t, search.Fill("LIST_"))
	must(t, page.Keyboard().Press("Enter")) // does not send the form
	must(t, expect.Locator(write).ToBeHidden())
	must(t, checkbox(page, forgeServer+"__"+issuesTool).Check())
	must(t, checkbox(page, forgeServer+"__"+pullsTool).Check())
	must(t, search.Fill("no such tool"))
	must(t, expect.Locator(page.Locator("[data-rule-none]")).ToBeVisible())
	must(t, expect.Locator(only).ToHaveText("3 selected"))
	must(t, only.Click())
	must(t, expect.Locator(page.Locator("[data-rule-tool]:visible")).ToHaveCount(3))
	must(t, only.Click())
	must(t, expect.Locator(write).ToBeVisible())
	must(t, expect.Locator(summary).ToHaveText("2 clients · 3 tools · Until removed"))
	must(t, expect.Locator(save).ToBeEnabled())
}

func TestUIWhitelistRuleLifecycle(t *testing.T) {
	page, clients := whitelistPortal(t, playwright.BrowserNewContextOptions{}, "ChatGPT", "Claude Code", "Cursor")
	failOnPageError(t, page)
	fillDigest(t, page)
	must(t, page.Locator("[data-rule-save]").Click())
	row := ruleRow(page, digestName)
	must(t, expect.Locator(row.GetByTestId("rule-clients").Locator("li")).ToHaveCount(2))
	must(t, expect.Locator(row.GetByTestId("rule-tools").Locator("code")).ToHaveText(
		[]string{forgeServer + "__" + issuesTool, forgeServer + "__" + pullsTool, forgeServer + "__" + searchTool}))
	for _, tool := range []string{searchTool, issuesTool, pullsTool} {
		forgeCall(t, clients[0], tool, true)
		forgeCall(t, clients[1], tool, true)
	}
	forgeCall(t, clients[0], writeTool, false)
	forgeCall(t, clients[2], searchTool, false)

	edit := page.GetByRole("link", playwright.PageGetByRoleOptions{Name: "Edit " + digestName})
	must(t, edit.Click())
	must(t, checkbox(page, forgeServer+"__"+searchTool).Uncheck())
	must(t, page.GetByRole("link", playwright.PageGetByRoleOptions{Name: "Cancel"}).Click())
	must(t, expect.Locator(page.Locator("[data-rule-form]")).ToHaveCount(0))
	forgeCall(t, clients[0], searchTool, true)

	must(t, edit.Click())
	must(t, checkbox(page, forgeServer+"__"+pullsTool).Uncheck())
	must(t, page.GetByLabel("All my clients").Check())
	must(t, expect.Locator(page.GetByTestId("client-choices")).ToBeHidden())
	must(t, expect.Locator(page.GetByTestId("all-clients-warning")).ToContainText("current and future"))
	must(t, expect.Locator(page.Locator("[data-rule-summary]")).ToHaveText(
		"All current and future clients · 2 tools · Until removed"))
	must(t, clickButton(page, saveRule))
	must(t, expect.Locator(row.GetByTestId("rule-clients")).ToHaveText("All my clients"))
	forgeCall(t, clients[2], searchTool, true)
	forgeCall(t, clients[0], pullsTool, false)

	cancelRemoval(t, page, row)
	confirmAction(t, row, removeRule)
	must(t, expect.Locator(page.GetByTestId("no-rules")).ToBeVisible())
	forgeCall(t, clients[0], searchTool, false)
}

func cancelRemoval(t *testing.T, page playwright.Page, row playwright.Locator) {
	t.Helper()
	posts := countPosts(page)
	must(t, button(row, removeRule).Click())
	dialog := row.GetByRole(confirmRole)
	must(t, expect.Locator(dialog).ToContainText("Remove rule "+digestName+"?"))
	must(t, expect.Locator(dialog).ToContainText("a session that is open, still apply"))
	must(t, button(dialog, "Cancel").Click())
	must(t, expect.Locator(row).ToBeVisible())
	if n := posts.Load(); n != 0 {
		t.Errorf("%d requests after a cancelled removal", n)
	}
}

func TestUIWhitelistWorksWithoutScript(t *testing.T) {
	noScript := playwright.BrowserNewContextOptions{JavaScriptEnabled: playwright.Bool(false)}
	page, clients := whitelistPortal(t, noScript, "ChatGPT")
	gotoPath(t, page, whitelistPath+"?add=1")
	must(t, expect.Locator(page.Locator("[data-rule-search]")).ToBeHidden())
	must(t, checkbox(page, "ChatGPT").Check())
	must(t, page.Locator("[data-rule-save]").Click())
	must(t, expect.Locator(page.GetByRole("alert")).ToHaveText("Choose at least one tool."))
	must(t, expect.Locator(checkbox(page, "ChatGPT")).ToBeChecked())
	must(t, checkbox(page, forgeServer+"__"+searchTool).Check())
	must(t, page.Locator("[data-rule-save]").Click())
	must(t, expect.Locator(ruleRow(page, "Unnamed rule")).ToBeVisible())
	forgeCall(t, clients[0], searchTool, true)
}

func TestUIAlwaysAllowAddsOneRule(t *testing.T) {
	page, clients := whitelistPortal(t, playwright.BrowserNewContextOptions{}, "ChatGPT", "Claude Code")
	forgeCall(t, clients[0], searchTool, false)
	forgeCall(t, clients[0], writeTool, false) // shares the request, but is not on the card
	gotoPath(t, page, "/")
	card := page.Locator("[data-pending-id]")
	must(t, expect.Locator(card.GetByTestId("always-allow")).ToContainText(
		"for this key and "+forgeServer+"__"+searchTool+" only"))
	approve := page.Locator("[data-pending-region] form[action$='/approve']")
	link, err := approve.GetAttribute("action")
	must(t, err)
	must(t, button(card, alwaysAllow).Click())
	result := page.GetByTestId("result")
	must(t, expect.Locator(result).ToHaveAttribute("data-tone", "ok"))
	must(t, expect.Locator(result).ToContainText("No session started."))
	wantContrast(t, "view rule", result.GetByRole("link", playwright.LocatorGetByRoleOptions{Name: viewRule}))
	if err := postDecision(page, link); err == nil {
		t.Error("the old approve link still works")
	}
	must(t, result.GetByRole("link", playwright.LocatorGetByRoleOptions{Name: viewRule}).Click())
	row := ruleRow(page, forgeServer+"__"+searchTool)
	must(t, expect.Locator(row.GetByTestId("rule-clients")).ToContainText("ChatGPT"))
	must(t, expect.Locator(row.GetByTestId("rule-tools").Locator("code")).ToHaveText(forgeServer+"__"+searchTool))
	forgeCall(t, clients[0], searchTool, true)
	forgeCall(t, clients[0], writeTool, false)
	forgeCall(t, clients[1], searchTool, false)
	confirmAction(t, row, removeRule)
	must(t, expect.Locator(page.GetByTestId("no-rules")).ToBeVisible())
	forgeCall(t, clients[0], searchTool, false)
}

func TestUIWhitelistFitsPhonesInBothThemes(t *testing.T) {
	long := strings.Repeat("notebook", 9)
	page, _ := whitelistPortal(t, playwright.BrowserNewContextOptions{}, "ChatGPT", "Claude Code", long)
	fillDigest(t, page)
	must(t, checkbox(page, long).Check())
	must(t, page.Locator("[data-rule-save]").Click())
	must(t, ruleRow(page, digestName).GetByRole("link", playwright.LocatorGetByRoleOptions{Name: "Edit"}).Click())
	for _, scheme := range []*playwright.ColorScheme{playwright.ColorSchemeLight, playwright.ColorSchemeDark} {
		must(t, page.EmulateMedia(playwright.PageEmulateMediaOptions{ColorScheme: scheme}))
		for _, width := range []int{320, 390, 768, 1280} {
			must(t, page.SetViewportSize(width, 900))
			fits, err := page.Evaluate("() => document.documentElement.scrollWidth <= document.documentElement.clientWidth")
			must(t, err)
			if fits != true {
				t.Errorf("the page scrolls sideways at %dpx", width)
			}
		}
		must(t, page.GetByLabel("Selected clients").Check())
		wantContrast(t, "client badge", page.GetByTestId("rule-clients").Locator("li").First())
		wantContrast(t, "tool", page.GetByTestId("rule-tools").Locator("code").First())
		wantContrast(t, "summary", page.Locator("[data-rule-summary]"))
		must(t, page.GetByLabel("All my clients").Check())
		wantContrast(t, "warning", page.GetByTestId("all-clients-warning"))
	}
}
