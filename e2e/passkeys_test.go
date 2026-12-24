//go:build e2e

package e2e

import (
	"testing"

	"github.com/mxschmitt/playwright-go"
)

const (
	addPasskeyButton = "Add passkey"
	passkeyLabel     = "e2e key"
)

// uiAddPasskey adds a passkey on the open settings page.
func uiAddPasskey(t *testing.T, page playwright.Page, password string) {
	t.Helper()
	must(t, page.Locator("#passkey-name").Fill(passkeyLabel))
	must(t, page.Locator("#passkey-current").Fill(password))
	must(t, clickButton(page, addPasskeyButton))
	must(t, expect.Locator(page.GetByText("Passkey added.")).ToBeVisible())
}

func TestUIAddPasskeyNeedsAConfirmation(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	addVirtualAuthenticator(t, page)
	uiAcceptInvite(t, page, logs, "alice")
	gotoPath(t, page, "/settings")
	refused := page.Locator("[data-passkey-error]")
	keys := page.GetByTestId("passkey")

	must(t, clickButton(page, addPasskeyButton))
	must(t, expect.Locator(refused).ToContainText("Enter your current password first"))
	must(t, page.Locator("#passkey-current").Fill("wrong"))
	must(t, clickButton(page, addPasskeyButton))
	must(t, expect.Locator(refused).ToContainText("The current password is wrong"))
	gotoPath(t, page, "/settings")
	must(t, expect.Locator(keys).ToHaveCount(0))

	uiAddPasskey(t, page, "alice-password-1")
	must(t, expect.Locator(keys).ToHaveCount(1))

	// The first authenticator confirms and refuses a second passkey; a second
	// authenticator takes it.
	addAuthenticator(t, page, "usb")
	must(t, clickButton(page, addPasskeyButton))
	must(t, expect.Locator(keys).ToHaveCount(2))
}
