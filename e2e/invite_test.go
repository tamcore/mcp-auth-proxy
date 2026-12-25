//go:build e2e

package e2e

import (
	"net/http"
	"net/http/httptest"
	"slices"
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

// TestErrorsNeverShowASecretLink forces an error at each step that opens an
// invite, approve or deny link.
func TestErrorsNeverShowASecretLink(t *testing.T) {
	const token = "0123456789abcdef0123456789abcdef0123456789abcdef"
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			panic(http.ErrAbortHandler) // drops the connection
		}
	}))
	t.Cleanup(ts.Close)
	e, _ := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	// Only now, or the proxy of this test can get the port.
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	for step, run := range map[string]func() error{
		"open invite":  func() error { _, err := acceptInvite(gone.URL+"/invite/"+token, "pw"); return err },
		"set password": func() error { _, err := acceptInvite(ts.URL+"/invite/"+token, "pw"); return err },
		"page.goto":    func() error { return openPage(page, gone.URL+"/invite/"+token) },
		"goto":         func() error { return openPage(page, gone.URL+"/approve/c1?sig="+token) },
		"connection":   func() error { return openPage(page, gone.URL+"/deny/c1?sig="+token) },
	} {
		err := run()
		if err == nil {
			t.Fatalf("%s: no error", step)
		}
		msg := strings.ToLower(err.Error())
		isSecret := func(part string) bool { return strings.Contains(msg, part) }
		if slices.ContainsFunc([]string{token, "sig=", "/invite/", "http://"}, isSecret) {
			t.Errorf("%s: the error has the link", step)
		}
		if !strings.Contains(msg, step) && !strings.Contains(msg, "err_connection_refused") {
			t.Errorf("%s: the error does not name the step", step)
		}
	}
}

// TestUIInviteResultByKeyboardOnPhoneAndDesktop mints a link with the
// keyboard and checks that the result fits.
func TestUIInviteResultByKeyboardOnPhoneAndDesktop(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	for _, width := range []int{375, 1280} {
		must(t, page.SetViewportSize(width, 800))
		gotoPath(t, page, "/admin")
		row := page.GetByTestId("user-row").Filter(playwright.LocatorFilterOptions{HasText: "bob"})
		must(t, row.GetByRole("button", playwright.LocatorGetByRoleOptions{Name: "New invite link"}).Focus())
		must(t, page.Keyboard().Press("Enter"))
		box := page.GetByTestId("new-invite")
		must(t, expect.Locator(box).ToBeVisible())
		fits, err := page.Evaluate(`() => {
  const box = document.querySelector("[data-testid=new-invite]").getBoundingClientRect();
  const root = document.documentElement;
  return root.scrollWidth <= root.clientWidth && box.left >= 0 && box.right <= root.clientWidth;
}`)
		must(t, err)
		if fits != true {
			t.Errorf("the result does not fit at %dpx", width)
		}
		must(t, box.Locator("[data-copy]").Focus())
		must(t, page.Keyboard().Press("Enter"))
		must(t, expect.Locator(box.GetByRole("status")).Not().ToHaveText(""))
		_, err = page.Reload()
		must(t, err)
		must(t, expect.Locator(page.GetByTestId("invite-gone")).ToBeVisible())

		alice := page.GetByTestId("user-row").Filter(playwright.LocatorFilterOptions{HasText: "alice"})
		must(t, alice.GetByRole("button", playwright.LocatorGetByRoleOptions{Name: "New password reset link"}).Focus())
		must(t, page.Keyboard().Press("Enter"))
		must(t, expect.Locator(box.Locator("h2")).ToContainText("Password reset link for alice"))
		gotoPath(t, page, "/settings")
		_, err = page.GoBack()
		must(t, err)
		must(t, expect.Locator(page.GetByTestId("user-row").First()).ToBeVisible())
		must(t, expect.Locator(box).ToHaveCount(0))
	}
}
