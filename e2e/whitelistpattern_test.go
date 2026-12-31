//go:build e2e

package e2e

import (
	"fmt"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

const (
	selectMatches = "Select matches"
	listPattern   = forgeServer + "__list_*"
)

// openRuleForm opens the form for a new rule for the client ChatGPT.
func openRuleForm(t *testing.T, page playwright.Page) {
	t.Helper()
	gotoPath(t, page, whitelistPath+"?add=1")
	must(t, page.Locator("#rule-name").Fill(digestName))
	must(t, checkbox(page, "ChatGPT").Check())
}

func TestUIWhitelistPatternSuggestsServerCase(t *testing.T) {
	page, _ := forgePortal(t, playwright.BrowserNewContextOptions{}, repoForge(t), "ChatGPT")
	openRuleForm(t, page)
	const conditions = `(owner="tamcore", repo="packtrace")`
	const wrong = "Github__*" + conditions
	input := page.Locator("#new-pattern")
	must(t, input.Fill(wrong))
	must(t, clickButton(page, selectMatches))
	must(t, expect.Locator(page.Locator("#form-error")).ToHaveText(
		`Server names are case-sensitive. Start the pattern with "github__".`))
	must(t, expect.Locator(input).ToHaveValue(wrong))
	must(t, expect.Locator(checkbox(page, "ChatGPT")).ToBeChecked())
	must(t, expect.Locator(page.Locator("[data-rule-save]")).ToBeDisabled())

	must(t, input.Fill(forgeServer+"__*"+conditions))
	must(t, clickButton(page, selectMatches))
	must(t, expect.Locator(page.Locator(ruleSummary)).ToHaveText("1 client · 3 tools with conditions · Until removed"))
	must(t, expect.Locator(page.GetByTestId("no-rules")).ToBeVisible())
}

func TestUIWhitelistPatternSelectsAndFollows(t *testing.T) {
	page, clients := whitelistPortal(t, playwright.BrowserNewContextOptions{}, "ChatGPT", "Cursor")
	failOnPageError(t, page)
	openRuleForm(t, page)
	text, summary := page.Locator("#new-pattern"), page.Locator("[data-rule-summary]")
	must(t, text.Fill("github__*(owner=\"x\")"))
	must(t, text.Press("Enter")) // from the keyboard
	must(t, expect.Locator(page.Locator("#patterns").GetByText("it has no field owner")).ToBeVisible())
	must(t, expect.Locator(text).ToHaveValue("github__*(owner=\"x\")"))
	must(t, expect.Locator(checkbox(page, "ChatGPT")).ToBeChecked())

	must(t, text.Fill(listPattern))
	must(t, clickButton(page, selectMatches))
	pattern := page.GetByTestId("rule-patterns").Locator("li[data-rule-pattern]")
	must(t, expect.Locator(pattern).ToBeInViewport())
	must(t, expect.Locator(pattern.Locator("summary")).ToHaveText(listPattern+" matches 2 tools now, 2 not read-only"))
	must(t, expect.Locator(summary).ToHaveText("1 client · 2 tools · Until removed"))
	must(t, pattern.Locator("summary").Press("Enter"))
	must(t, expect.Locator(pattern.GetByText(forgeServer+"__"+issuesTool)).ToBeVisible())

	must(t, text.Fill(forgeServer+"_*")) // overlaps; each tool counts once
	must(t, clickButton(page, selectMatches))
	must(t, expect.Locator(pattern).ToHaveCount(2))
	must(t, expect.Locator(summary).ToHaveText("1 client · 5 tools · Until removed"))
	must(t, checkbox(page, forgeServer+"__"+writeTool).Uncheck())
	future := pattern.First().GetByRole("checkbox")
	must(t, expect.Locator(future).Not().ToBeChecked())
	must(t, future.Check())
	must(t, expect.Locator(summary).ToHaveText("1 client · 4 tools and future matches · Until removed"))
	wantCoverageInTheForm(t, page, pattern)
	must(t, page.Locator("[data-rule-save]").Click())

	row := ruleRow(page, digestName)
	must(t, expect.Locator(row.GetByTestId("rule-tools").Locator("code")).ToHaveCount(5))
	must(t, expect.Locator(row.GetByTestId("rule-tools")).ToContainText(listPattern+" and future tools"))
	forgeCall(t, clients[0], issuesTool, true)
	forgeCall(t, clients[0], searchTool, true)
	forgeCall(t, clients[0], writeTool, false)
	forgeCall(t, clients[1], issuesTool, false)

	must(t, row.GetByRole("link", playwright.LocatorGetByRoleOptions{Name: "Edit"}).Click())
	must(t, expect.Locator(pattern).ToHaveCount(1))
	must(t, expect.Locator(future).ToBeChecked())
	for _, tool := range []string{searchTool, issuesTool, pullsTool, issueReadTool} {
		must(t, checkbox(page, forgeServer+"__"+tool).Uncheck())
	}
	must(t, expect.Locator(summary).ToHaveText("1 client · 2 tools and future matches · Until removed"))
	must(t, clickButton(page, saveRule))
	forgeCall(t, clients[0], pullsTool, true)
	forgeCall(t, clients[0], issuesTool, true)
	forgeCall(t, clients[0], searchTool, false)
}

// wantCoverageInTheForm starts with github__list_* for future tools and
// github__* without. It leaves the form as it was.
func wantCoverageInTheForm(t *testing.T, page playwright.Page, pattern playwright.Locator) {
	t.Helper()
	summary, only := page.Locator("[data-rule-summary]"), page.Locator("[data-rule-only]")
	shown := page.Locator("[data-rule-tool]:visible")
	issues := checkbox(page, forgeServer+"__"+issuesTool)
	row := page.Locator("[data-rule-tool]").Filter(playwright.LocatorFilterOptions{Has: issues})
	mark := row.Locator("[data-rule-covered]")
	lists, all := pattern.First().GetByRole("checkbox"), pattern.Last().GetByRole("checkbox")
	want := func(tools int, future string) {
		t.Helper()
		must(t, expect.Locator(summary).ToHaveText(fmt.Sprintf("1 client · %d tools%s · Until removed", tools, future)))
		must(t, expect.Locator(shown).ToHaveCount(tools))
	}
	must(t, expect.Locator(only).ToHaveText("4 allowed"))
	must(t, issues.Uncheck()) // the pattern still allows it
	must(t, expect.Locator(mark).ToHaveText("allowed by "+listPattern))
	must(t, only.Click())
	want(4, " and future matches")
	must(t, issues.Check())
	must(t, issues.Uncheck()) // stays in the view, because the pattern covers it
	must(t, expect.Locator(issues).ToBeFocused())
	want(4, " and future matches")
	wantFocusAfterClearing(t, page, summary, only)

	must(t, all.Check())
	must(t, expect.Locator(mark).ToHaveText("allowed by "+listPattern+", "+forgeServer+"__*"))
	want(5, " and future matches") // also the cleared issue_write
	must(t, lists.Uncheck())
	must(t, expect.Locator(mark).ToHaveText("allowed by "+forgeServer+"__*"))
	want(5, " and future matches")
	must(t, all.Uncheck()) // the last pattern that covers it
	must(t, expect.Locator(mark).ToBeHidden())
	want(3, "")
	must(t, only.Click())
	must(t, expect.Locator(only).ToHaveText("3 selected"))

	must(t, issues.Check())
	must(t, lists.Check())
	must(t, expect.Locator(only).ToHaveText("4 allowed"))
}

// wantFocusAfterClearing clears tools that no pattern covers, by keyboard in the
// view of the allowed ones, and selects them again.
func wantFocusAfterClearing(t *testing.T, page playwright.Page, summary, only playwright.Locator) {
	t.Helper()
	shown := page.Locator("[data-rule-tool]:visible")
	read, last := checkbox(page, forgeServer+"__issue_read"), checkbox(page, forgeServer+"__"+searchTool)
	for i, step := range []struct {
		clear, focused playwright.Locator
	}{{read, checkbox(page, forgeServer+"__"+issuesTool)}, {last, checkbox(page, forgeServer+"__"+pullsTool)}} {
		must(t, step.clear.Press("Space"))
		must(t, expect.Locator(step.clear).ToBeHidden())
		must(t, expect.Locator(step.focused).ToBeFocused())
		must(t, expect.Locator(shown).ToHaveCount(3-i))
		want := fmt.Sprintf("1 client · %d tools and future matches · Until removed", 3-i)
		must(t, expect.Locator(summary).ToHaveText(want))
	}
	must(t, only.Click())
	must(t, read.Check())
	must(t, last.Check())
	must(t, only.Click())
}

func TestUIWhitelistPatternWithoutScript(t *testing.T) {
	page, clients := whitelistPortal(t,
		playwright.BrowserNewContextOptions{JavaScriptEnabled: playwright.Bool(false)}, "ChatGPT")
	openRuleForm(t, page)
	must(t, page.Locator("#new-pattern").Fill(listPattern))
	must(t, page.Locator("[data-rule-save]").Click()) // does not lose the pattern and saves nothing yet
	must(t, expect.Locator(page.GetByTestId("no-rules")).ToBeVisible())
	must(t, expect.Locator(checkbox(page, forgeServer+"__"+issuesTool)).ToBeChecked())
	must(t, page.Locator("[data-rule-save]").Click())
	must(t, expect.Locator(ruleRow(page, digestName)).ToBeVisible())
	forgeCall(t, clients[0], pullsTool, true)
	forgeCall(t, clients[0], searchTool, false)
}

func TestUIWhitelistPatternFitsAndIsReachable(t *testing.T) {
	page, _ := whitelistPortal(t, playwright.BrowserNewContextOptions{}, "ChatGPT")
	openRuleForm(t, page)
	must(t, page.Locator("#new-pattern").Fill(forgeServer+"__*"))
	must(t, clickButton(page, selectMatches))
	pattern := page.GetByTestId("rule-patterns").Locator("li[data-rule-pattern]")
	must(t, pattern.Locator("summary").Click())
	for _, scheme := range []*playwright.ColorScheme{playwright.ColorSchemeLight, playwright.ColorSchemeDark} {
		must(t, page.EmulateMedia(playwright.PageEmulateMediaOptions{ColorScheme: scheme}))
		wantContrast(t, "pattern", pattern.Locator("summary"))
		wantContrast(t, "explanation", pattern.Locator("label span span"))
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
