//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/mxschmitt/playwright-go"
)

const (
	pullTool, reviewTool, codeTool = "pull_request_read", "pull_request_review_write", "search_code"
	repoSelector                   = `github__*(owner="tamcore", repo~="mcp-*")`
	usualApproval                  = "No match: this rule does not allow the call"
	ruleSummary                    = "[data-rule-summary]"
)

// repoForge is a server whose tools have the fields of a repository always,
// sometimes or never.
func repoForge(t *testing.T) string {
	t.Helper()
	const repo = `"owner":{"type":"string"},"repo":{"type":"string"}`
	srv := mcp.NewServer(&mcp.Implementation{Name: forgeServer, Version: "1"}, nil)
	for name, schema := range map[string]string{
		pullTool: `{"type":"object","required":["owner","repo","method"],"properties":{` + repo +
			`,"method":{"type":"string","enum":["get","get_diff"]}}}`,
		reviewTool: `{"type":"object","required":["owner","repo","method"],"properties":{` + repo +
			`,"threadId":{"type":"string"},"method":{"type":"string","enum":["create","resolve_thread"]}}}`,
		"search_issues": `{"type":"object","required":["query"],"properties":{"query":{"type":"string"},` + repo + `}}`,
		codeTool:        `{"type":"object","required":["query"],"properties":{"query":{"type":"string"}}}`,
	} {
		srv.AddTool(&mcp.Tool{Name: name, InputSchema: json.RawMessage(schema),
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: name != reviewTool}},
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "ran " + name}}}, nil
			})
	}
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)
	return ts.URL
}

func repoCall(t *testing.T, sess *mcp.ClientSession, tool, repo string, runs bool) {
	t.Helper()
	res := callTool(t, sess, forgeServer+"__"+tool,
		map[string]any{"owner": "tamcore", "repo": repo, "method": "get", "query": "repo:tamcore/" + repo})
	if got := textOf(res); (got == "ran "+tool) != runs || runs == strings.Contains(got, "one-time code") {
		t.Errorf("%s for %s, runs %v: %q", tool, repo, runs, got)
	}
}

func fillConditions(t *testing.T, page playwright.Page) (card playwright.Locator) {
	t.Helper()
	openRuleForm(t, page)
	must(t, page.Locator("#new-pattern").Fill(repoSelector))
	must(t, clickButton(page, selectMatches))
	card = page.Locator("[data-rule-conditions]")
	must(t, expect.Locator(card.GetByTestId("field-counts").Locator("dd")).ToHaveText([]string{"2", "1", "1"}))
	return card
}

func withConditions(page playwright.Page, tool string) playwright.Locator {
	return checkbox(page, forgeServer+"__"+tool+" with conditions")
}

func trySample(t *testing.T, page playwright.Page, arguments string) playwright.Locator {
	t.Helper()
	must(t, page.Locator("#sample-arguments").Fill(arguments))
	must(t, clickButton(page, "Compare"))
	result := page.GetByTestId("sample-result")
	must(t, expect.Locator(result).ToBeInViewport())
	return result
}

func TestUIWhitelistConditionsLifecycle(t *testing.T) {
	page, clients := forgePortal(t, playwright.BrowserNewContextOptions{}, repoForge(t), "ChatGPT", "Cursor")
	failOnPageError(t, page)
	card, summary := fillConditions(t, page), page.Locator(ruleSummary)
	must(t, expect.Locator(page.GetByTestId("scope-warning")).ToContainText("does not prove what a call affects"))
	must(t, expect.Locator(card.GetByTestId("other-fields")).ToHaveText("Not compared: method, threadId"))
	must(t, expect.Locator(summary).ToHaveText("1 client · 3 tools with conditions · Until removed"))
	must(t, withConditions(page, reviewTool).Uncheck())
	must(t, expect.Locator(summary).ToHaveText("1 client · 2 tools with conditions · Until removed"))

	must(t, expect.Locator(page.Locator("#sample-arguments")).ToHaveValue(
		"{\n  \"owner\": \"tamcore\",\n  \"repo\": \"mcp-example\"\n}"))
	result := trySample(t, page, `{"owner":"tamcore","repo":"example-app"}`)
	must(t, expect.Locator(result).ToContainText(usualApproval))
	must(t, expect.Locator(result).ToContainText("repo does not match"))
	must(t, expect.Locator(withConditions(page, reviewTool)).Not().ToBeChecked())
	result = trySample(t, page, `{"owner":"tamcore","repo":"mcp-auth-proxy"}`)
	must(t, expect.Locator(result).ToContainText("Match: no code needed"))

	wantStaleResult(t, page, result)
	overlap := card.Locator("li").Filter(playwright.LocatorFilterOptions{HasText: pullTool}).Locator("[data-rule-any]")
	exact := page.GetByTestId("tool-choices").GetByRole("checkbox",
		playwright.LocatorGetByRoleOptions{Name: forgeServer + "__" + pullTool})
	must(t, expect.Locator(overlap).ToBeHidden())
	must(t, exact.Check())
	must(t, expect.Locator(overlap).ToBeVisible())
	must(t, expect.Locator(summary).ToHaveText("1 client · 1 tool + 2 tools with conditions · Until removed"))
	must(t, exact.Uncheck())
	must(t, page.Locator("[data-rule-save]").Click())

	row := ruleRow(page, digestName)
	must(t, expect.Locator(row.GetByTestId("rule-conditions")).ToContainText(`(owner="tamcore", repo~="mcp-*")`))
	repoCall(t, clients[0], pullTool, "mcp-auth-proxy", true)
	repoCall(t, clients[0], pullTool, "containerfoo", false)
	repoCall(t, clients[0], codeTool, "mcp-auth-proxy", false)
	repoCall(t, clients[1], pullTool, "mcp-auth-proxy", false)

	wantAlwaysAllowBeyondConditions(t, page, clients[0])
	gotoPath(t, page, whitelistPath)
	must(t, page.GetByRole("link", playwright.PageGetByRoleOptions{Name: "Edit " + digestName}).Click())
	must(t, withConditions(page, pullTool).Uncheck())
	must(t, clickButton(page, saveRule))
	repoCall(t, clients[0], pullTool, "mcp-auth-proxy", false)
	repoCall(t, clients[0], "search_issues", "mcp-auth-proxy", true)
	confirmAction(t, row, removeRule)
	must(t, expect.Locator(page.GetByTestId("no-rules")).ToBeVisible())
	repoCall(t, clients[0], "search_issues", "mcp-auth-proxy", false)
}

// wantStaleResult starts and ends with a matching call.
func wantStaleResult(t *testing.T, page playwright.Page, result playwright.Locator) {
	t.Helper()
	const stale = "The call or the selection changed. Compare again."
	text, tool := page.Locator("#sample-arguments"), page.Locator("#sample-tool")
	want := func(shown, hidden string) {
		t.Helper()
		must(t, expect.Locator(result.GetByText(shown)).ToBeVisible())
		must(t, expect.Locator(result.GetByText(hidden)).ToBeHidden())
	}
	matching, err := text.InputValue()
	must(t, err)
	want("Match: no code needed", stale)
	must(t, text.Fill(`{"owner":"tamcore","repo":"example-app"}`))
	want(stale, "Match: no code needed")
	must(t, clickButton(page, "Compare"))
	want(usualApproval, stale)
	exact := page.GetByTestId("tool-choices").GetByRole("checkbox",
		playwright.LocatorGetByRoleOptions{Name: forgeServer + "__" + pullTool})
	must(t, exact.Check())
	want(stale, usualApproval)
	must(t, clickButton(page, "Compare"))
	want("Match: no code needed", stale)
	want("This rule also allows the tool with any arguments.", stale)
	must(t, exact.Uncheck())
	want(stale, "Match: no code needed")
	_, err = tool.SelectOption(playwright.SelectOptionValues{Values: &[]string{forgeServer + "__search_issues"}})
	must(t, err)
	want(stale, "Match: no code needed")
	_, err = tool.SelectOption(playwright.SelectOptionValues{Values: &[]string{forgeServer + "__" + pullTool}})
	must(t, err)
	must(t, text.Fill(matching))
	must(t, clickButton(page, "Compare"))
	want("Match: no code needed", stale)
}

// wantAlwaysAllowBeyondConditions decides the open request for pullTool. The
// existing rule with conditions does not count as the same permission.
func wantAlwaysAllowBeyondConditions(t *testing.T, page playwright.Page, client *mcp.ClientSession) {
	t.Helper()
	gotoPath(t, page, "/")
	card := page.Locator("[data-pending-id]").Filter(playwright.LocatorFilterOptions{HasText: "ChatGPT"})
	must(t, button(card, alwaysAllow).Click())
	must(t, page.GetByRole("link", playwright.PageGetByRoleOptions{Name: viewRule}).Click())
	must(t, expect.Locator(page.GetByTestId("rule")).ToHaveCount(2))
	repoCall(t, client, pullTool, "containerfoo", true)

	must(t, page.GetByRole("link", playwright.PageGetByRoleOptions{Name: "Edit " + digestName}).Click())
	must(t, expect.Locator(page.GetByTestId("other-rules")).ToContainText(forgeServer+"__"+pullTool))
	gotoPath(t, page, whitelistPath)
	confirmAction(t, ruleRow(page, forgeServer+"__"+pullTool), removeRule)
	must(t, expect.Locator(page.GetByTestId("rule")).ToHaveCount(1))
	repoCall(t, client, pullTool, "containerfoo", false)
	repoCall(t, client, pullTool, "mcp-auth-proxy", true)
}

// The footer counts tools, not boxes, and each row names what still allows it.
func TestUIWhitelistConditionsCountCoveredTools(t *testing.T) {
	page, clients := forgePortal(t, playwright.BrowserNewContextOptions{}, repoForge(t), "ChatGPT")
	fillConditions(t, page)
	must(t, page.Locator("#new-pattern").Fill(strings.Replace(repoSelector, "*", "pull_*", 1)))
	must(t, clickButton(page, selectMatches))
	row := page.Locator("[data-rule-limited=" + forgeServer + "__" + pullTool + "]")
	marks := row.Locator("[data-rule-by]:visible")
	all, pulls := page.GetByLabel("Include future tools that match github__*"), page.GetByLabel(
		"Include future tools that match github__pull_*")
	want := func(tools string, by ...string) {
		t.Helper()
		must(t, expect.Locator(page.Locator(ruleSummary)).ToHaveText("1 client · "+tools+" · Until removed"))
		must(t, expect.Locator(marks).ToHaveCount(len(by)))
		for i, name := range by {
			must(t, expect.Locator(marks.Nth(i)).ToHaveText("allowed by "+name+" with these conditions"))
		}
	}
	want("3 tools with conditions")
	must(t, all.Check())
	must(t, pulls.Check())
	want("3 tools with conditions and future matches", "github__*", "github__pull_*")
	for _, tool := range []string{pullTool, reviewTool, "search_issues"} {
		must(t, withConditions(page, tool).Uncheck())
	}
	want("3 tools with conditions and future matches", "github__*", "github__pull_*")
	must(t, clickButton(page, addRule))
	edit := page.GetByRole("link", playwright.PageGetByRoleOptions{Name: "Edit " + digestName})
	must(t, edit.Click())
	want("3 tools with conditions and future matches", "github__*", "github__pull_*")
	must(t, all.Uncheck())
	want("2 tools with conditions and future matches", "github__pull_*")
	must(t, clickButton(page, saveRule))
	repoCall(t, clients[0], pullTool, "mcp-auth-proxy", true)
	repoCall(t, clients[0], "search_issues", "mcp-auth-proxy", false)
	must(t, edit.Click())
	want("2 tools with conditions and future matches", "github__pull_*")
	must(t, pulls.Uncheck())
	must(t, expect.Locator(page.Locator(ruleSummary)).ToHaveText("Choose at least one tool."))
}

// Another rule matters as soon as its client is selected, and what is left out of
// the conditions can still be allowed by the same form.
func TestUIWhitelistConditionsNameOtherGrants(t *testing.T) {
	page, _ := forgePortal(t, playwright.BrowserNewContextOptions{}, repoForge(t), "ChatGPT", "Cursor")
	gotoPath(t, page, whitelistPath+"?add=1")
	must(t, page.Locator("#rule-name").Fill("Everything"))
	must(t, checkbox(page, "Cursor").Check())
	must(t, checkbox(page, forgeServer+"__"+pullTool).Check())
	must(t, clickButton(page, addRule))

	openRuleForm(t, page)
	must(t, checkbox(page, forgeServer+"__"+codeTool).Check())
	must(t, page.Locator("#new-pattern").Fill(repoSelector))
	must(t, clickButton(page, selectMatches))
	left := page.Locator("[data-rule-conditions] details")
	must(t, expect.Locator(left.Locator("summary")).ToHaveText(
		"1 matching tool is left out: these conditions do not allow it"))
	must(t, expect.Locator(checkbox(page, forgeServer+"__"+codeTool)).ToBeChecked())

	other := page.GetByTestId("other-rules")
	must(t, expect.Locator(other).ToHaveCount(1))
	must(t, expect.Locator(other).ToBeHidden())
	must(t, checkbox(page, "Cursor").Check())
	must(t, expect.Locator(other).ToBeVisible())
	must(t, expect.Locator(other).ToContainText("The rule Everything allows it with any arguments for Cursor #"))
	must(t, checkbox(page, "Cursor").Uncheck())
	must(t, expect.Locator(other).ToBeHidden())
	must(t, page.GetByLabel("All my clients").Check())
	must(t, expect.Locator(other).ToBeVisible())
	must(t, page.GetByLabel("Selected clients").Check())
	must(t, expect.Locator(other).ToBeHidden())
	must(t, checkbox(page, "Cursor").Check())
	must(t, clickButton(page, addRule))
	must(t, page.GetByRole("link", playwright.PageGetByRoleOptions{Name: "Edit " + digestName}).Click())
	must(t, expect.Locator(other).ToBeVisible())
}

// innerText is what a person sees, with every space.
func wantInnerText(t *testing.T, in playwright.Locator, want string) {
	t.Helper()
	must(t, expect.Locator(in).ToBeVisible())
	if got, err := in.InnerText(); err != nil || got != want {
		t.Errorf("shown %q, %v, want %q", got, err, want)
	}
}

func TestUIWhitelistConditionsWithoutScript(t *testing.T) {
	page, clients := forgePortal(t, playwright.BrowserNewContextOptions{JavaScriptEnabled: playwright.Bool(false)},
		repoForge(t), "ChatGPT")
	fillConditions(t, page)
	result := trySample(t, page, `{"owner":"tamcore"}`)
	must(t, expect.Locator(result).ToContainText("repo is missing"))
	must(t, expect.Locator(result).ToContainText("Result of the last comparison:"))
	must(t, page.Locator("[data-rule-save]").Click())
	must(t, expect.Locator(ruleRow(page, digestName)).ToBeVisible())
	repoCall(t, clients[0], pullTool, "mcp-auth-proxy", true)
	repoCall(t, clients[0], pullTool, "containerfoo", false)
}

func TestUIWhitelistConditionsFitAndAreReachable(t *testing.T) {
	page, _ := forgePortal(t, playwright.BrowserNewContextOptions{}, repoForge(t), "ChatGPT")
	card := fillConditions(t, page)
	result := trySample(t, page, `{"owner":"tamcore"}`)
	must(t, card.Locator("summary").Click())
	for _, scheme := range []*playwright.ColorScheme{playwright.ColorSchemeLight, playwright.ColorSchemeDark} {
		must(t, page.EmulateMedia(playwright.PageEmulateMediaOptions{ColorScheme: scheme}))
		wantContrast(t, "warning", page.GetByTestId("scope-warning"))
		wantContrast(t, "other fields", card.GetByTestId("other-fields"))
		wantContrast(t, "counts", card.GetByTestId("field-counts").Locator("dt").First())
		wantContrast(t, "result", result.GetByText(usualApproval))
		for _, width := range []int{320, 1280} {
			must(t, page.SetViewportSize(width, 900))
			fits, err := page.Evaluate("() => document.documentElement.scrollWidth <= document.documentElement.clientWidth")
			must(t, err)
			if fits != true {
				t.Errorf("the page scrolls sideways at %dpx", width)
			}
		}
	}
	if missed := missedControls(t, page); len(missed) != 0 {
		t.Errorf("no visible focus on %q", missed)
	}
}

// The consent page is open while another tab changes only the text of a
// condition.
func TestUIConsentFollowsConditions(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	for _, width := range []int{375, 1280} {
		page := newPage(t, e, playwright.BrowserNewContextOptions{Viewport: &playwright.Size{Width: width, Height: 812}})
		if width == 375 {
			uiAcceptInvite(t, page, logs, "alice")
		} else {
			gotoPath(t, page, "/login")
			must(t, page.Locator("#username").Fill("alice"))
			must(t, page.Locator("#password").Fill("alice-password-1"))
			must(t, clickButton(page, "Log in"))
		}
		saveForAll := func(p playwright.Page, conditions string) {
			t.Helper()
			gotoPath(t, p, whitelistPath+"?add=1")
			must(t, p.Locator("#rule-name").Fill(conditions))
			must(t, p.GetByLabel("All my clients").Check())
			must(t, p.Locator("#new-pattern").Fill("echo__echo"+conditions))
			must(t, clickButton(p, selectMatches))
			wantInnerText(t, p.Locator("[data-rule-conditions]").GetByTestId("conditions-text"), conditions)
			must(t, p.Locator("[data-rule-save]").Click())
			wantInnerText(t, p.GetByTestId("rule").Last().GetByTestId("conditions-text"), conditions)
		}
		first, second := `(text="a  b")`, `(text="a b")` // only a space differs
		saveForAll(page, first)
		gotoPath(t, page, authorizePath(false))
		shown := page.GetByTestId("consent-conditions")
		wantInnerText(t, shown.GetByTestId("conditions-text"), first)
		other, err := page.Context().NewPage()
		must(t, err)
		saveForAll(other, second)
		must(t, clickButton(page, "Grant identity"))
		must(t, expect.Locator(page.GetByTestId("consent-changed")).ToBeVisible())
		wantInnerText(t, shown.GetByTestId("conditions-text").Last(), second)
		gotoPath(t, other, whitelistPath)
		for left := 1; left >= 0; left-- {
			confirmAction(t, other.GetByTestId("rule").Last(), removeRule)
			must(t, expect.Locator(other.GetByTestId("rule")).ToHaveCount(left))
		}
	}
}
