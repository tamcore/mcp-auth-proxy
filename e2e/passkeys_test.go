//go:build e2e

package e2e

import (
	"strings"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

const (
	addPasskeyButton = "Add passkey"
	passkeyLabel     = "e2e key"
)

// addVirtualAuthenticator gives the page a platform authenticator that
// always verifies the user.
func addVirtualAuthenticator(t *testing.T, page playwright.Page) {
	t.Helper()
	addAuthenticator(t, page, "internal")
}

func addAuthenticator(t *testing.T, page playwright.Page, transport string) {
	t.Helper()
	cdp, err := page.Context().NewCDPSession(page)
	must(t, err)
	_, err = cdp.Send("WebAuthn.enable", map[string]any{})
	must(t, err)
	_, err = cdp.Send("WebAuthn.addVirtualAuthenticator", map[string]any{"options": map[string]any{
		"protocol": "ctap2", "transport": transport, "hasResidentKey": true,
		"hasUserVerification": true, "isUserVerified": true, "automaticPresenceSimulation": true,
	}})
	must(t, err)
}

// uiAddPasskey adds a passkey on the open settings page.
func uiAddPasskey(t *testing.T, page playwright.Page, password string) {
	t.Helper()
	uiAddNamedPasskey(t, page, passkeyLabel, password)
}

func uiAddNamedPasskey(t *testing.T, page playwright.Page, name, password string) {
	t.Helper()
	must(t, page.Locator("#passkey-name").Fill(name))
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

// passkeyLayout returns by how much the page is wider than the window, and how
// many names in the list reach into the Delete button beside them.
const passkeyLayout = `() => {
  const { scrollWidth, clientWidth } = document.documentElement;
  const crossed = [...document.querySelectorAll("[data-testid=passkey]")].filter((row) => {
    const button = row.querySelector("button").getBoundingClientRect();
    return [...row.querySelector("strong").getClientRects()].some((text) =>
      text.right > button.left && text.bottom > button.top && text.top < button.bottom);
  });
  return [scrollWidth - clientWidth, crossed.length].join(" ");
}`

func press(t *testing.T, page playwright.Page, keys ...string) {
	t.Helper()
	for _, key := range keys {
		must(t, page.Keyboard().Press(key))
	}
}

// TestUIPasskeysWithLongNames has two passkeys, one with the longest name that
// the form takes and no place to break it.
func TestUIPasskeysWithLongNames(t *testing.T) {
	const password = "alice-password-1"
	long := strings.Repeat("W", 60)
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	addVirtualAuthenticator(t, page)
	uiAcceptInvite(t, page, logs, "alice")
	gotoPath(t, page, settingsPage)
	uiAddNamedPasskey(t, page, long, password)
	addAuthenticator(t, page, "usb")
	uiAddNamedPasskey(t, page, "short", password)
	keys := page.GetByTestId("passkey")
	must(t, expect.Locator(keys).ToHaveCount(2))
	must(t, expect.Locator(page.GetByTestId("remaining-passkeys")).ToContainText(long))

	for _, width := range []int{320, 1280} {
		must(t, page.SetViewportSize(width, 600))
		gotoPath(t, page, settingsPage)
		layout, err := page.Evaluate(passkeyLayout)
		must(t, err)
		if layout != "0 0" {
			t.Errorf("%dpx: wider than the window and names over a button: %v, want 0 0", width, layout)
		}
		if missed := missedControls(t, page); len(missed) != 0 {
			t.Errorf("%dpx: no visible focus on %q", width, missed)
		}

		gotoPath(t, page, settingsPage)
		must(t, page.Locator("#passkey-name").Focus())
		press(t, page, "Tab")
		must(t, expect.Locator(page.Locator("#passkey-current")).ToBeFocused())
		must(t, page.Keyboard().Type("wrong"))
		press(t, page, "Tab", "Enter") // the button
		alert := page.Locator("[data-passkey-error]")
		must(t, expect.Locator(alert).ToContainText("The current password is wrong"))
		must(t, expect.Locator(alert).ToHaveAttribute("role", "alert"))
	}

	press(t, page, "Shift+Tab", "Shift+Tab", "Shift+Tab")
	must(t, expect.Locator(keys.Last().GetByRole("button")).ToBeFocused())
	press(t, page, "Enter", "Tab", "Enter") // open the question, pass Cancel, delete
	must(t, expect.Locator(keys).ToHaveCount(1))
}
