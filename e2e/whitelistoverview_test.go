//go:build e2e

package e2e

import (
	"testing"

	"github.com/mxschmitt/playwright-go"
)

func saveLongRule(t *testing.T, page playwright.Page) {
	t.Helper()
	openRuleForm(t, page)
	for _, name := range []string{issuesTool, pullsTool, searchTool, "issue_read", writeTool} {
		must(t, checkbox(page, forgeServer+"__"+name).Check())
	}
	must(t, page.Locator("[data-rule-save]").Click())
}

func TestUIWhitelistDisclosureWithoutScript(t *testing.T) {
	opts := playwright.BrowserNewContextOptions{JavaScriptEnabled: playwright.Bool(false)}
	page, _ := whitelistPortal(t, opts, "ChatGPT")
	saveLongRule(t, page)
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
