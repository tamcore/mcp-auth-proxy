//go:build e2e

package e2e

import (
	"testing"

	"github.com/mxschmitt/playwright-go"
)

const (
	originalConditions = `(owner="tamcore", repo~="mcp-*")`
	previewEntry       = "Preview changes"
	replacementInput   = "#replacement"
)

func editDigest(t *testing.T, page playwright.Page) playwright.Locator {
	t.Helper()
	row := ruleRow(page, digestName)
	must(t, row.GetByRole("link", playwright.LocatorGetByRoleOptions{Name: "Edit " + digestName}).Click())
	return row
}

func TestUIWhitelistEditSharedConditions(t *testing.T) {
	page, _ := forgePortal(t, playwright.BrowserNewContextOptions{}, repoForge(t), "ChatGPT")
	failOnPageError(t, page)
	card := fillConditions(t, page)
	must(t, withConditions(page, reviewTool).Uncheck())
	must(t, clickButton(page, addRule))

	row := editDigest(t, page)

	const after = `(owner="tamcore", repo="packtrace")`
	edit, input := card.GetByText("Edit conditions"), page.Locator(replacementInput)
	must(t, edit.Click())
	must(t, expect.Locator(input).ToHaveValue(originalConditions))
	must(t, input.Fill(after))
	must(t, clickButton(page, "Cancel edit"))
	must(t, expect.Locator(card.GetByTestId("conditions-text")).ToHaveText(originalConditions))

	must(t, edit.Click())
	const invalid = `(repo=packtrace)`
	must(t, input.Fill(invalid))
	must(t, clickButton(page, previewEntry))
	must(t, expect.Locator(page.Locator("#form-error")).ToBeVisible())
	must(t, expect.Locator(input).ToHaveValue(invalid))
	must(t, input.Fill(after))
	must(t, clickButton(page, previewEntry))
	must(t, expect.Locator(card.GetByTestId("conditions-text")).ToHaveText(after))
	must(t, expect.Locator(row.GetByTestId("conditions-text")).ToHaveText(originalConditions))
	must(t, expect.Locator(withConditions(page, pullTool)).ToBeChecked())
	must(t, expect.Locator(withConditions(page, "search_issues")).ToBeChecked())
	must(t, expect.Locator(card.Locator("[data-rule-conditional]:checked")).ToHaveCount(2))
	must(t, expect.Locator(page.Locator("[name=tool]:checked")).ToHaveCount(0))
	must(t, clickButton(page, "Compare"))
	must(t, expect.Locator(page.GetByTestId("sample-result")).ToContainText("Match: no code needed"))
	must(t, expect.Locator(row.GetByTestId("conditions-text")).ToHaveText(originalConditions))
	must(t, clickButton(page, saveRule))
	must(t, expect.Locator(row.GetByTestId("conditions-text")).ToHaveText(after))
	must(t, expect.Locator(row.GetByTestId("rule-tools").Locator("code")).ToHaveText([]string{
		forgeServer + "__" + pullTool, forgeServer + "__search_issues", after,
	}))
}

// A saved future pattern and its independently checked tools are distinct grants.
func TestUIWhitelistEditFuturePatternWithoutScript(t *testing.T) {
	page, _ := whitelistPortal(t,
		playwright.BrowserNewContextOptions{JavaScriptEnabled: playwright.Bool(false)}, "ChatGPT")
	openRuleForm(t, page)
	must(t, page.Locator("#new-pattern").Fill(listPattern))
	must(t, clickButton(page, selectMatches))
	pattern := page.Locator("[data-rule-pattern]")
	must(t, pattern.GetByRole("checkbox").Check())
	must(t, checkbox(page, forgeServer+"__"+pullsTool).Uncheck())
	must(t, clickButton(page, addRule))

	row := editDigest(t, page)
	must(t, pattern.GetByText("Edit pattern").Click())
	input := page.Locator(replacementInput)
	must(t, expect.Locator(input).ToHaveValue(listPattern))
	const replacement = forgeServer + "__issue_*"
	must(t, input.Fill(replacement))
	must(t, clickButton(page, previewEntry))
	must(t, expect.Locator(pattern.GetByRole("checkbox")).ToBeChecked())
	must(t, expect.Locator(pattern.Locator("summary")).ToContainText(replacement))
	must(t, expect.Locator(row.GetByTestId("rule-tools")).ToContainText(listPattern))
	must(t, clickButton(page, saveRule))
	must(t, expect.Locator(row.GetByTestId("rule-tools").Locator("code")).ToHaveText([]string{
		forgeServer + "__" + issuesTool, replacement,
	}))
	must(t, expect.Locator(row.GetByTestId("rule-future")).ToBeVisible())
}

func TestUIWhitelistEditOneSearch(t *testing.T) {
	page, _ := forgePortal(t, playwright.BrowserNewContextOptions{}, repoForge(t), "ChatGPT")
	fillConditions(t, page)
	const search = forgeServer + "__" + codeTool
	const old = search + `(query~="repo:me/old *")`
	must(t, page.Locator("#new-pattern").Fill(old))
	must(t, clickButton(page, selectMatches))
	must(t, clickButton(page, addRule))
	row := editDigest(t, page)
	must(t, clickButton(page, "Edit tool "+search))
	input := page.Locator(replacementInput)
	must(t, expect.Locator(input).ToHaveValue(old))
	const changed = `(query~="repo:me/new *")`
	must(t, input.Fill(search+changed))
	must(t, clickButton(page, previewEntry))
	must(t, expect.Locator(withConditions(page, codeTool)).ToBeChecked())
	must(t, expect.Locator(withConditions(page, pullTool)).ToBeChecked())
	must(t, clickButton(page, saveRule))
	must(t, expect.Locator(row.GetByTestId("conditions-text")).ToHaveText([]string{
		originalConditions, changed,
	}))
}
