//go:build e2e

package e2e

import (
	"testing"

	"github.com/mxschmitt/playwright-go"
)

func saveLongRule(t *testing.T, page playwright.Page) {
	t.Helper()
	openRuleForm(t, page)
	for _, name := range []string{issuesTool, pullsTool, searchTool, issueReadTool, writeTool} {
		must(t, checkbox(page, forgeServer+"__"+name).Check())
	}
	must(t, page.Locator("[data-rule-save]").Click())
}

func TestUIWhitelistDisclosureWithoutScript(t *testing.T) {
	opts := playwright.BrowserNewContextOptions{JavaScriptEnabled: playwright.Bool(false)}
	page, _ := whitelistPortal(t, opts, "ChatGPT")
	saveLongRule(t, page)
	must(t, expect.Locator(page.Locator("[data-rules-filter]")).ToBeHidden())
	row := ruleRow(page, digestName)
	summary := row.Locator("summary")
	must(t, expect.Locator(summary).ToHaveText("5 tools"))
	tools := row.GetByTestId("rule-tools").Locator("code")
	must(t, expect.Locator(tools.First()).ToBeHidden())
	must(t, summary.Press("Enter"))
	must(t, expect.Locator(tools).ToHaveCount(5))
	must(t, expect.Locator(tools.Last()).ToBeVisible())
	must(t, summary.Press("Space"))
	must(t, expect.Locator(tools.First()).ToBeHidden())
}

func TestUIWhitelistSearchKeepsWholeRules(t *testing.T) {
	page, _ := whitelistPortal(t, playwright.BrowserNewContextOptions{}, "ChatGPT", "Cursor")
	failOnPageError(t, page)
	saveLongRule(t, page)
	gotoPath(t, page, whitelistPath+"?add=1")
	must(t, page.Locator("#rule-name").Fill("Write issues"))
	must(t, checkbox(page, "Cursor").Check())
	must(t, checkbox(page, forgeServer+"__"+writeTool).Check())
	must(t, page.Locator("[data-rule-save]").Click())
	row, other := ruleRow(page, digestName), ruleRow(page, "Write issues")
	must(t, expect.Locator(other.GetByTestId("rule-tools")).ToBeVisible())
	id, err := row.GetAttribute("id")
	must(t, err)
	search := page.GetByLabel("Search rules")
	must(t, search.Fill(" LIST_PULL "))
	must(t, expect.Locator(row).ToBeVisible())
	must(t, expect.Locator(other).ToBeHidden())
	must(t, row.Locator("summary").Click())
	must(t, expect.Locator(row.GetByTestId("rule-tools").Locator("code:visible")).ToHaveCount(5))
	must(t, search.Fill("cursor"))
	must(t, expect.Locator(row).ToBeHidden())
	must(t, expect.Locator(other).ToBeVisible())
	_, err = page.Evaluate("id => { location.hash = id }", id)
	must(t, err)
	must(t, expect.Locator(search).ToHaveValue(""))
	must(t, expect.Locator(row).ToBeVisible())
	must(t, search.Fill("github"))
	must(t, expect.Locator(row).ToBeVisible())
	must(t, expect.Locator(other).ToBeVisible())
	must(t, search.Fill("unknown"))
	must(t, expect.Locator(page.GetByText("No matching rules")).ToBeVisible())
	must(t, search.Clear())
	must(t, expect.Locator(row.GetByTestId("rule-tools")).ToBeVisible())
	must(t, expect.Locator(other).ToBeVisible())
}
