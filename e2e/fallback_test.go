//go:build e2e

package e2e

import (
	"strings"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

// failOnPageError fails the test on an uncaught script error.
func failOnPageError(t *testing.T, page playwright.Page) {
	t.Helper()
	page.OnPageError(func(err error) { t.Errorf("uncaught script error: %v", err) })
}

func TestUILoginOnAnIPExplainsMissingPasskeys(t *testing.T) {
	e, logs := startMultiUserEnvAt(t, "127.0.0.1")
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	failOnPageError(t, page)
	uiAcceptInvite(t, page, logs, "alice")
	gotoPath(t, page, "/settings")
	must(t, expect.Locator(page.GetByText("Passkeys need a base_url with a host name.")).ToBeVisible())
	must(t, clickButton(page, "Log out"))
	must(t, expect.Locator(page.GetByTestId("passkeys-off")).ToContainText("Log in with your password"))
	must(t, expect.Locator(page.Locator("[data-passkey-login]")).ToHaveCount(0))
	must(t, page.Locator("#username").Fill("alice"))
	must(t, page.Locator("#password").Fill("wrong"))
	must(t, clickButton(page, "Log in"))
	must(t, expect.Locator(page.GetByRole("alert").First()).ToContainText("Wrong username or password"))
	must(t, expect.Locator(page.GetByTestId("passkeys-off")).ToBeVisible())
	must(t, page.Locator("#username").Fill("alice"))
	must(t, page.Locator("#password").Fill("alice-password-1"))
	must(t, clickButton(page, "Log in"))
	must(t, expect.Locator(page.GetByTestId("username")).ToHaveText("alice"))
}

func TestUICancelledPasskeyLoginCanBeRepeated(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	failOnPageError(t, page)
	addVirtualAuthenticator(t, page)
	uiAcceptInvite(t, page, logs, "alice")
	gotoPath(t, page, "/settings")
	must(t, page.Locator("#passkey-name").Fill("e2e key"))
	must(t, clickButton(page, "Add passkey"))
	must(t, expect.Locator(page.GetByText("Passkey added.")).ToBeVisible())
	must(t, clickButton(page, "Log out"))

	_, err := page.Evaluate(`() => {
  const real = navigator.credentials.get.bind(navigator.credentials);
  navigator.credentials.get = async () => {
    navigator.credentials.get = real;
    throw new DOMException("denied", "NotAllowedError");
  };
}`)
	must(t, err)
	must(t, clickButton(page, passkeyButton))
	must(t, expect.Locator(page.Locator("[data-passkey-error]")).ToContainText("cancelled or timed out"))
	must(t, clickButton(page, passkeyButton))
	must(t, expect.Locator(page.GetByTestId("username")).ToHaveText("alice"))
}

func TestUICopyWithoutClipboardAccess(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	setup := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, setup, logs, "alice")
	cookies, err := setup.Context().Cookies()
	must(t, err)
	for name, script := range map[string]string{
		"absent": `Object.defineProperty(navigator, "clipboard", {value: undefined});`,
		"denied": `Object.defineProperty(navigator, "clipboard", {value: {
  writeText: () => Promise.reject(new DOMException("denied", "NotAllowedError"))}});`,
	} {
		page := newPage(t, e, playwright.BrowserNewContextOptions{})
		failOnPageError(t, page)
		for _, c := range cookies {
			must(t, page.Context().AddCookies([]playwright.OptionalCookie{c.ToOptionalCookie()}))
		}
		must(t, page.AddInitScript(playwright.Script{Content: playwright.String(script)}))
		gotoPath(t, page, "/")
		must(t, page.Locator("#label").Fill(name))
		must(t, page.Locator("form[action='/portal/key'] button[type=submit]").Click())
		card := page.GetByTestId("new-key")
		for _, what := range []string{"Token", "Endpoint", "Header", "Claude Code", "URL"} {
			button := card.GetByRole("button", playwright.LocatorGetByRoleOptions{
				Name: "Copy " + what, Exact: playwright.Bool(true)})
			must(t, button.Click())
			must(t, expect.Locator(card.GetByRole("status")).ToContainText(what+" is selected"))
			want, err := button.GetAttribute("data-copy")
			must(t, err)
			got, err := page.Evaluate("() => getSelection().toString()")
			must(t, err)
			if strings.TrimSpace(got.(string)) != want {
				t.Errorf("%s: the selection for %s is not the value to copy", name, what)
			}
		}
	}
}

func TestUICopyAnnouncesSuccess(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{
		Permissions: []string{"clipboard-read", "clipboard-write"}})
	failOnPageError(t, page)
	uiAcceptInvite(t, page, logs, "alice")
	must(t, page.Locator("#label").Fill("notebook"))
	must(t, page.Locator("form[action='/portal/key'] button[type=submit]").Click())
	card := page.GetByTestId("new-key")
	status := card.GetByRole("status")
	must(t, expect.Locator(status).ToHaveText(""))
	for _, what := range []string{"Endpoint", "Token"} {
		must(t, clickButton(page, "Copy "+what))
		must(t, expect.Locator(status).ToHaveText(what+" copied."))
	}
}
