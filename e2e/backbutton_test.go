//go:build e2e

package e2e

import (
	"testing"

	"github.com/mxschmitt/playwright-go"
)

func TestUIBackAfterLogoutShowsNoPrivatePage(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	private, login := page.GetByTestId("username"), page.Locator("form[action='/login']")
	gotoPath(t, page, auditPath)
	gotoPath(t, page, "/settings")
	must(t, clickButton(page, logoutButton))
	must(t, expect.Locator(login).ToBeVisible())
	for _, name := range []string{"settings", "audit log"} {
		_, err := page.GoBack()
		must(t, err)
		must(t, expect.Locator(login).ToBeVisible())
		if n, err := private.Count(); err != nil || n != 0 {
			t.Errorf("Back shows the %s after the logout", name)
		}
	}
}
