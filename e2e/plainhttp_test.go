//go:build e2e

package e2e

import (
	"strings"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

// plainHost is not a loopback name, so over http the browser sends no fetch
// metadata to it.
const plainHost = "proxy.test"

func TestUIFormsWorkOverPlainHTTP(t *testing.T) {
	e, logs := startMultiUserEnvAt(t, plainHost)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "bob") // a form on a page with a token in its address
	uiNewToken(t, page, "notebook")
	must(t, clickButton(page, logoutButton))
	gotoPath(t, page, authorizePath(false))
	must(t, page.Locator("#username").Fill("bob"))
	must(t, page.Locator("#password").Fill("bob-password-1"))
	must(t, clickButton(page, "Log in"))

	referrer := make(chan string, 1)
	page.OnRequest(func(r playwright.Request) {
		if strings.HasPrefix(r.URL(), oauthCallback) {
			referrer <- r.Headers()["referer"]
		}
	})
	got := clientCallback(t, page, "Grant identity")
	if !got.Query().Has("code") {
		t.Error("the consent form gives the client no code")
	}
	if r := <-referrer; r != "" {
		t.Error("another site gets a referrer")
	}
}
