//go:build e2e

package e2e

import (
	"strings"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

const (
	settingsPage  = "/settings"
	signedOutText = "You are signed out. Reload this page, log in and try again."
)

// scriptAction is a button whose script asks the server, with the place of its
// error text.
type scriptAction struct{ path, button, request, status string }

func scriptActions() map[string]scriptAction {
	return map[string]scriptAction{
		"add passkey":  {settingsPage, "[data-passkey-add]", "**/settings/passkeys/confirm", "[data-passkey-error]"},
		"tools dialog": {"/", "[data-tools=echo]", "**/portal/upstream/tools?*", "[data-tools-status]"},
		"device":       {settingsPage, "[data-push-enable]", subscribeRoute, "[data-push-status]"},
	}
}

func TestUIScriptsSayWhyARequestFailed(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	login := loginCopier(t, e, logs)
	for name, action := range scriptActions() {
		for want, fail := range map[string]func(playwright.Route) error{
			signedOutText: nil, // answered by the real server
			"The proxy does not answer. Check your connection and try again.": func(r playwright.Route) error {
				return r.Abort()
			},
			"The proxy answered with an error (503). Try again later.": func(r playwright.Route) error {
				return r.Fulfill(playwright.RouteFulfillOptions{Status: playwright.Int(503), Body: "unavailable"})
			},
			"its own reason": func(r playwright.Route) error { return fulfill(r, 500, `{"error":"its own reason"}`) },
		} {
			page := login()
			must(t, page.AddInitScript(playwright.Script{Content: playwright.String(`const EXISTING = "none";` + fakePush)}))
			gotoPath(t, page, action.path)
			if fail == nil {
				must(t, page.Context().ClearCookies())
			} else {
				must(t, page.Route(action.request, func(r playwright.Route) { _ = fail(r) }))
			}
			must(t, page.Locator(action.button).Click())
			must(t, expect.Locator(page.Locator(action.status)).ToContainText(want))
			if t.Failed() {
				t.Fatalf("%s: want %q", name, want)
			}
		}
	}
}

// TestUIPasskeyLoginBehindARedirect has a proxy in front that ended its own
// login: the login page itself needs none.
func TestUIPasskeyLoginBehindARedirect(t *testing.T) {
	e, _ := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	gotoPath(t, page, "/login")
	must(t, page.Route("**/login/passkey/begin", func(r playwright.Route) {
		_ = r.Fulfill(playwright.RouteFulfillOptions{Status: playwright.Int(302),
			Headers: map[string]string{"Location": "/login"}})
	}))
	must(t, clickButton(page, passkeyButton))
	must(t, expect.Locator(page.Locator("[data-passkey-error]")).ToHaveText(signedOutText))
}

func TestUIEnableDeviceAfterARefusedForm(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	login := loginCopier(t, e, logs)
	for name, refuse := range map[string]func(playwright.Page){
		"push target": func(page playwright.Page) {
			must(t, page.Locator("#ntfy-url").Fill("https://127.0.0.1:1"))
			must(t, page.Locator("#ntfy-topic").Fill("topic"))
			must(t, page.Locator("form[action='/portal/notify'] button").Click())
		},
		"password": func(page playwright.Page) {
			for _, field := range []string{"#current", "#new-password", "#new-password2"} {
				must(t, page.Locator(field).Fill("not-the-password"))
			}
			must(t, page.Locator("form[action='/settings/password'] button").Click())
		},
	} {
		page := login()
		must(t, page.AddInitScript(playwright.Script{Content: playwright.String(`const EXISTING = "none";` + fakePush)}))
		must(t, page.Route(subscribeRoute, func(r playwright.Route) { _ = fulfill(r, 200, deviceStored) }))
		gotoPath(t, page, settingsPage)
		refuse(page)
		failure := page.Locator("p.alert-error[role=alert]:visible")
		must(t, expect.Locator(failure).ToHaveCount(1))
		posts := countPosts(page)
		must(t, page.Locator("[data-push-enable]").Click())
		must(t, expect.Locator(page.GetByText("This device now gets notifications.")).ToBeVisible())
		must(t, expect.Locator(failure).ToHaveCount(0))
		if n := posts.Load(); n != 1 || !strings.HasSuffix(page.URL(), "/settings?done=device") {
			t.Errorf("%s: %d requests after enabling, want 1", name, n)
		}
	}
}
