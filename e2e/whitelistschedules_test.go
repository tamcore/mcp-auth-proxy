//go:build e2e

package e2e

import (
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"
)

const (
	lunchWindow  = "Daily lunch"
	saveWindow   = "Save schedule"
	startField   = "#schedule-start"
	windowChoice = "#rule-schedule"
)

func addLunchWindow(t *testing.T, page playwright.Page) {
	t.Helper()
	gotoPath(t, page, whitelistPath+"?schedule=new")
	must(t, page.Locator("#schedule-name").Fill(lunchWindow))
	must(t, page.Locator("#schedule-zone").Fill("UTC"))
	must(t, page.Locator(startField).Fill(time.Now().UTC().Add(-time.Minute).Format("2006-01-02T15:04")))
	_, err := page.Locator("#schedule-repeat").SelectOption(playwright.SelectOptionValues{Values: &[]string{"daily"}})
	must(t, err)
	must(t, expect.Locator(checkbox(page, "Require read-only tools")).ToBeChecked())
	wantAllInSight(t, page, "new schedule")
	must(t, clickButton(page, saveWindow))
	must(t, expect.Locator(page.GetByTestId("schedule")).ToContainText("In window"))
}

func chooseLunch(t *testing.T, page playwright.Page) {
	t.Helper()
	_, err := page.Locator(windowChoice).SelectOption(playwright.SelectOptionValues{Indexes: &[]int{1}})
	must(t, err)
}

func TestUIWhitelistScheduledReadOnly(t *testing.T) {
	page, clients := forgePortal(t, playwright.BrowserNewContextOptions{}, repoForge(t), "ChatGPT")
	failOnPageError(t, page)
	must(t, page.SetViewportSize(375, 850))
	addLunchWindow(t, page)
	openRuleForm(t, page)
	chooseLunch(t, page)
	must(t, page.Locator("#new-pattern").Fill("github__pull_request_*"))
	must(t, clickButton(page, selectMatches))
	must(t, expect.Locator(page.Locator(ruleSummary)).ToContainText(lunchWindow))
	must(t, expect.Locator(page.Locator(ruleSummary)).ToContainText("Read-only"))
	must(t, page.Locator("input[name=future]").Check())
	must(t, page.Locator("[data-rule-save]").Click())
	row := page.GetByTestId("schedule")
	must(t, expect.Locator(row).ToContainText(digestName))
	must(t, expect.Locator(ruleRow(page, digestName)).ToContainText(lunchWindow))
	wantAllInSight(t, page, "linked schedule")
	repoCall(t, clients[0], pullTool, "mcp-test", true)
	repoCall(t, clients[0], reviewTool, "mcp-test", false)
	must(t, row.GetByRole("link", playwright.LocatorGetByRoleOptions{Name: "Edit schedule " + lunchWindow}).Click())
	must(t, expect.Locator(page.Locator("#schedule-editor")).ToContainText(digestName))
	must(t, page.Locator(startField).Fill("2099-12-31T22:00"))
	must(t, clickButton(page, saveWindow))
	must(t, expect.Locator(row).ToContainText("Outside window"))
	repoCall(t, clients[0], pullTool, "mcp-test", false)
}

func TestUIWhitelistScheduleWithoutScript(t *testing.T) {
	options := playwright.BrowserNewContextOptions{JavaScriptEnabled: playwright.Bool(false)}
	page, clients := whitelistPortal(t, options, "ChatGPT")
	addLunchWindow(t, page)
	openRuleForm(t, page)
	chooseLunch(t, page)
	must(t, checkbox(page, forgeServer+"__"+issuesTool).Check())
	must(t, page.Locator("[data-rule-save]").Click())
	row := page.GetByTestId("schedule")
	must(t, expect.Locator(row).ToContainText(digestName))
	forgeCall(t, clients[0], issuesTool, false) // no hint
	must(t, row.GetByRole("link", playwright.LocatorGetByRoleOptions{Name: "Edit schedule " + lunchWindow}).Click())
	must(t, checkbox(page, "Require read-only tools").Uncheck())
	must(t, clickButton(page, saveWindow))
	must(t, expect.Locator(row).Not().ToContainText("Read-only"))
	forgeCall(t, clients[0], issuesTool, true)
}
