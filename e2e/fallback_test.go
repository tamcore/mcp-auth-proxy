//go:build e2e

package e2e

import (
	"strings"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

// copyNames are the values of a new key, in the order of their copy buttons.
func copyNames() []string {
	return []string{"Token", "Endpoint", "Header", "Claude Code", "Vibe", "Codex", "URL"}
}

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
	must(t, clickButton(page, logoutButton))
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
	uiAddPasskey(t, page, "alice-password-1")
	must(t, clickButton(page, logoutButton))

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
		for _, what := range copyNames() {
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
	for i, what := range copyNames() {
		must(t, clickButton(page, "Copy "+what))
		must(t, expect.Locator(status).ToHaveText(what+" copied."))
		want, err := card.Locator("dd code").Nth(i).InnerText()
		must(t, err)
		got, err := page.Evaluate("navigator.clipboard.readText()")
		must(t, err)
		if got != want {
			t.Errorf("%s clipboard contents differ from the displayed value", what)
		}
	}
}

// TestUICopyByKeyboardOnPhoneAndDesktop presses every copy button of a new
// key without clipboard access and checks that the hint is on the screen.
func TestUICopyByKeyboardOnPhoneAndDesktop(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	failOnPageError(t, page)
	uiAcceptInvite(t, page, logs, "alice")
	must(t, page.AddInitScript(playwright.Script{Content: playwright.String(
		`Object.defineProperty(navigator, "clipboard", {value: undefined});`)}))
	for _, width := range []int{375, 1280} {
		must(t, page.SetViewportSize(width, 800))
		gotoPath(t, page, "/")
		must(t, page.Locator("#label").Fill("notebook"))
		must(t, page.Locator("form[action='/portal/key'] button[type=submit]").Click())
		card := page.GetByTestId("new-key")
		buttons := card.Locator("[data-copy]")
		must(t, buttons.First().Focus())
		for i, what := range copyNames() {
			must(t, expect.Locator(buttons.Nth(i)).ToBeFocused())
			must(t, page.Keyboard().Press("Enter"))
			must(t, expect.Locator(card.GetByRole("status")).ToContainText(what+" is selected"))
			must(t, expect.Locator(buttons.Nth(i)).ToBeFocused())
			got, err := page.Evaluate("() => getSelection().toString().trim()")
			must(t, err)
			if want, err := buttons.Nth(i).GetAttribute("data-copy"); err != nil || got != want {
				t.Errorf("%dpx: %s is not what is selected", width, what)
			}
			must(t, page.Keyboard().Press("Tab"))
		}
		fits, err := page.Evaluate("() => document.documentElement.scrollWidth <= document.documentElement.clientWidth")
		must(t, err)
		if fits != true {
			t.Errorf("%dpx: the page scrolls sideways", width)
		}
	}
}
