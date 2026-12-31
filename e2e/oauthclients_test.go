//go:build e2e

package e2e

import (
	"testing"

	"github.com/mxschmitt/playwright-go"
)

func TestUIAdminManagesOAuthClients(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	gotoPath(t, page, "/admin")
	must(t, page.GetByRole("link", playwright.PageGetByRoleOptions{Name: "Manage OAuth clients"}).Click())
	id, redirect := page.Locator("#client-id"), page.Locator("#redirect-uris")
	must(t, id.Fill("vibe"))
	must(t, page.Locator("#client-name").Fill("Vibe CLI"))
	must(t, redirect.Fill("http://example.org/callback"))
	must(t, clickButton(page, "Register client"))
	must(t, expect.Locator(redirect).ToHaveAttribute("aria-invalid", "true"))
	must(t, expect.Locator(id).ToHaveValue("vibe"))
	const loopback = "http://127.0.0.1:47823/callback"
	must(t, redirect.Fill(loopback))
	must(t, clickButton(page, "Register client"))
	row := page.GetByTestId("oauth-client").Filter(playwright.LocatorFilterOptions{HasText: "vibe"})
	must(t, expect.Locator(row).ToContainText(loopback))
	must(t, row.GetByRole("link").Click())
	must(t, expect.Locator(id).ToHaveAttribute("readonly", ""))
	must(t, page.Locator("#client-name").Fill("Laptop CLI"))
	const updated = "http://127.0.0.1:47824/callback"
	must(t, redirect.Fill(updated))
	must(t, clickButton(page, "Save changes"))
	must(t, expect.Locator(row).ToContainText("Laptop CLI"))
	must(t, expect.Locator(row).ToContainText(updated))
	confirmAction(t, row, deleteButton)
	must(t, expect.Locator(row).ToHaveCount(0))
}
