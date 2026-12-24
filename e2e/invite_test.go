//go:build e2e

package e2e

import (
	"net/http"
	"strings"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

// uiMintLink presses the user's link button and returns the shown address.
// Failures never print it.
func uiMintLink(t *testing.T, page playwright.Page, user, button, heading string) string {
	t.Helper()
	row := page.GetByTestId("user-row").Filter(playwright.LocatorFilterOptions{HasText: user})
	must(t, row.GetByRole("button", playwright.LocatorGetByRoleOptions{Name: button}).Click())
	box := page.GetByTestId("new-invite")
	must(t, expect.Locator(box.Locator("h2")).ToContainText(heading))
	link, err := box.Locator("code").TextContent()
	must(t, err)
	if !strings.Contains(link, "/invite/") {
		t.Fatal("no link shown")
	}
	return link
}

func uiLinkStatus(t *testing.T, e *env, link string) int {
	t.Helper()
	resp, err := e.client.Get(link)
	if err != nil {
		t.Fatal("could not open the link")
	}
	_ = resp.Body.Close()
	return resp.StatusCode
}

func TestUIInviteResultSurvivesARefresh(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	admin := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, admin, logs, "alice")
	gotoPath(t, admin, "/admin")

	invite := uiMintLink(t, admin, "bob", "New invite link", "Invite link for bob")
	_, err := admin.Reload()
	must(t, err)
	must(t, expect.Locator(admin.GetByTestId("invite-gone")).ToBeVisible())
	must(t, expect.Locator(admin.GetByTestId("new-invite")).ToHaveCount(0))
	if got := uiLinkStatus(t, e, invite); got != http.StatusOK {
		t.Fatalf("after a reload the link returns %d", got)
	}
	_ = setPasswordViaInvite(t, invite, "bob-password-1")
	if got := uiLinkStatus(t, e, invite); got != http.StatusNotFound {
		t.Fatalf("a used link returns %d", got)
	}

	gotoPath(t, admin, "/admin")
	reset := uiMintLink(t, admin, "bob", "New password reset link", "Password reset link for bob")
	gotoPath(t, admin, "/settings")
	_, err = admin.GoBack()
	must(t, err)
	must(t, expect.Locator(admin.GetByTestId("new-invite")).ToHaveCount(0))
	_ = setPasswordViaInvite(t, reset, "bob-password-2")

	bob := newPage(t, e, playwright.BrowserNewContextOptions{})
	gotoPath(t, bob, "/login")
	must(t, bob.Locator("#username").Fill("bob"))
	must(t, bob.Locator("#password").Fill("bob-password-2"))
	must(t, bob.Locator("form[action='/login'] button").Click())
	must(t, expect.Locator(bob.GetByTestId("username")).ToHaveText("bob"))
}
