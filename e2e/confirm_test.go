//go:build e2e

package e2e

import (
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"
)

const (
	addServerButton = "Add server"
	deleteButton    = "Delete"
	revokeButton    = "Revoke"
	confirmRole     = "alertdialog"
)

func button(in playwright.Locator, name string) playwright.Locator {
	return in.GetByRole("button", playwright.LocatorGetByRoleOptions{Name: name, Exact: playwright.Bool(true)})
}

// confirmAction starts an action that needs a confirmation, and confirms it.
func confirmAction(t *testing.T, in playwright.Locator, name string) {
	t.Helper()
	must(t, button(in, name).Click())
	must(t, button(in.GetByRole(confirmRole), name).Click())
}

func addServer(t *testing.T, page playwright.Page, name string) playwright.Locator {
	t.Helper()
	must(t, page.Locator("#up-name").Fill(name))
	must(t, page.Locator("#up-url").Fill(httpMCPUpstream(t)))
	must(t, page.GetByRole("button", playwright.PageGetByRoleOptions{Name: addServerButton}).Click())
	server := page.GetByTestId("server").Filter(playwright.LocatorFilterOptions{HasText: name})
	must(t, expect.Locator(server).ToBeVisible())
	return server
}

func portalWithKeyAndServer(t *testing.T) (page playwright.Page, key, server playwright.Locator) {
	t.Helper()
	e, logs := startMultiUserEnv(t)
	page = newPage(t, e, playwright.BrowserNewContextOptions{HasTouch: playwright.Bool(true),
		Viewport: &playwright.Size{Width: 375, Height: 812}})
	uiAcceptInvite(t, page, logs, "alice")
	uiNewToken(t, page, "phone")
	gotoPath(t, page, "/")
	return page, page.GetByTestId("key"), addServer(t, page, "mine")
}

func countPosts(page playwright.Page) *atomic.Int32 {
	posts := new(atomic.Int32)
	page.OnRequest(func(r playwright.Request) {
		if r.Method() == http.MethodPost {
			posts.Add(1)
		}
	})
	return posts
}

// cancelAction opens and leaves the confirmation by keyboard and by touch.
func cancelAction(t *testing.T, page playwright.Page, in playwright.Locator, action, title, about string) {
	t.Helper()
	dialog, opener := in.GetByRole(confirmRole), button(in, action)
	must(t, opener.Focus())
	must(t, page.Keyboard().Press("Enter"))
	must(t, expect.Locator(dialog).ToContainText(title))
	must(t, expect.Locator(dialog).ToContainText(about))
	must(t, expect.Locator(button(dialog, "Cancel")).ToBeFocused())
	must(t, page.Keyboard().Press("Escape"))
	must(t, expect.Locator(dialog).ToHaveCount(0))
	must(t, expect.Locator(opener).ToBeFocused())

	must(t, opener.Tap())
	must(t, expect.Locator(dialog).ToBeInViewport(playwright.LocatorAssertionsToBeInViewportOptions{
		Ratio: playwright.Float(1)}))
	must(t, button(dialog, "Cancel").Tap())
	must(t, expect.Locator(dialog).ToHaveCount(0))
}

func TestUICancelledConfirmationSendsNothing(t *testing.T) {
	page, key, server := portalWithKeyAndServer(t)
	posts := countPosts(page)
	ref, err := key.GetByTestId("key-ref").TextContent()
	must(t, err)
	ref, _, _ = strings.Cut(ref, " ")
	openManage(t, key)
	cancelAction(t, page, key, revokeButton, "Revoke key phone "+ref+"?", "Clients that use this key lose access at once.")
	cancelAction(t, page, server, deleteButton, "Delete your server mine?", "No key uses it.")
	if n := posts.Load(); n != 0 {
		t.Fatalf("%d requests after cancelled actions", n)
	}
	gotoPath(t, page, "/")
	openManage(t, key)
	must(t, expect.Locator(button(key, revokeButton)).ToBeVisible())
	must(t, expect.Locator(server).ToBeVisible())
}

func TestUIConfirmedActionIsSentOnce(t *testing.T) {
	page, key, server := portalWithKeyAndServer(t)
	posts := countPosts(page)
	sent := make(chan playwright.Route, 2)
	must(t, page.Route("**/portal/key/revoke", func(r playwright.Route) { sent <- r }))
	openManage(t, key)
	must(t, button(key, revokeButton).Tap())
	_, err := button(key.GetByRole(confirmRole), revokeButton).Evaluate(
		"(b) => { b.click(); setTimeout(() => b.click()); }", nil)
	must(t, err)
	var first playwright.Route
	select {
	case first = <-sent:
	case <-time.After(10 * time.Second):
		t.Fatal("the confirmed action was not sent")
	}
	select {
	case <-sent:
		t.Fatal("the second click sent the action again")
	case <-time.After(300 * time.Millisecond):
	}
	must(t, first.Continue())
	must(t, expect.Locator(key.GetByText("revoked")).ToBeVisible())
	if n := posts.Load(); n != 1 {
		t.Fatalf("%d requests after one confirmation, want 1", n)
	}
	must(t, expect.Locator(server).ToBeVisible())
	confirmAction(t, key, "Remove")
	must(t, expect.Locator(key).ToHaveCount(0))
}

func TestUIAdminCannotDisableThemselves(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	gotoPath(t, page, "/admin")
	row := func(name string) playwright.Locator {
		return page.GetByTestId("user-row").Filter(playwright.LocatorFilterOptions{HasText: name})
	}
	must(t, expect.Locator(button(row("alice"), "Disable")).ToHaveCount(0))
	confirmAction(t, row("bob"), "Disable")
	must(t, expect.Locator(row("bob").GetByText("disabled")).ToBeVisible())
	must(t, button(row("bob"), "Enable").Click())
	must(t, expect.Locator(button(row("bob"), "Disable")).ToBeVisible())
}
