//go:build e2e

package e2e

import (
	"net/http"
	"net/url"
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

func TestUIConfirmationCanBeCancelledAndSendsOnce(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{HasTouch: playwright.Bool(true),
		Viewport: &playwright.Size{Width: 375, Height: 812}})
	uiAcceptInvite(t, page, logs, "alice")
	uiNewToken(t, page, "phone")
	gotoPath(t, page, "/")
	server := addServer(t, page, "mine")
	key := page.GetByTestId("key")
	var posts atomic.Int32
	page.OnRequest(func(r playwright.Request) {
		if r.Method() == http.MethodPost {
			posts.Add(1)
		}
	})
	ref, err := key.GetByTestId("key-ref").TextContent()
	must(t, err)
	ref, _, _ = strings.Cut(ref, " ")
	for _, tc := range []struct {
		in           playwright.Locator
		action       string
		title, about string
	}{
		{key, revokeButton, "Revoke key phone " + ref + "?", "Clients that use this key lose access at once."},
		{server, deleteButton, "Delete your server mine?", "No key uses it."},
	} {
		dialog := tc.in.GetByRole(confirmRole)
		opener := button(tc.in, tc.action)
		must(t, opener.Focus())
		must(t, page.Keyboard().Press("Enter"))
		must(t, expect.Locator(dialog).ToContainText(tc.title))
		must(t, expect.Locator(dialog).ToContainText(tc.about))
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
	if n := posts.Load(); n != 0 {
		t.Fatalf("%d requests after cancelled actions", n)
	}
	sent := make(chan playwright.Route, 2)
	must(t, page.Route("**/portal/key/revoke", func(r playwright.Route) { sent <- r }))
	must(t, button(key, revokeButton).Tap())
	_, err = button(key.GetByRole(confirmRole), revokeButton).Evaluate(
		"(b) => { b.click(); setTimeout(() => b.click()); }", nil)
	must(t, err)
	first := <-sent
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

func TestUIFormErrorsKeepTheInput(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{Viewport: &playwright.Size{Width: 375, Height: 812}})
	uiAcceptInvite(t, page, logs, "alice")
	wantError := func(field, text string) {
		t.Helper()
		input := page.Locator(field)
		must(t, expect.Locator(input).ToBeFocused())
		must(t, expect.Locator(input).ToBeInViewport())
		must(t, expect.Locator(input).ToHaveAttribute("aria-invalid", "true"))
		must(t, expect.Locator(input).ToHaveAccessibleDescription(text))
	}

	must(t, page.Locator("#label").Fill("my phone"))
	must(t, page.Locator("#ttl").Fill("30s"))
	must(t, page.Locator("section[aria-labelledby=create] input[value=private]").Uncheck())
	must(t, page.GetByRole("button", playwright.PageGetByRoleOptions{Name: "Create key"}).Click())
	const ttlError = "enter a duration in whole seconds from 1m to 168h, for example 4h or 90m"
	wantError("#ttl", ttlError)
	must(t, expect.Locator(page.Locator("#ttl")).ToHaveValue("30s"))
	must(t, expect.Locator(page.Locator("#label")).ToHaveValue("my phone"))
	must(t, expect.Locator(page.Locator("section[aria-labelledby=create] input[value=private]")).Not().ToBeChecked())
	must(t, page.Locator("#ttl").Fill("30m"))
	must(t, page.Keyboard().Press("Enter"))
	must(t, expect.Locator(page.GetByTestId("new-key")).ToBeVisible())

	must(t, page.GetByText("Edit session TTL").Click())
	edit := page.Locator("input[id^=ttl-]")
	must(t, edit.Fill("30s"))
	must(t, page.Keyboard().Press("Enter"))
	wantError("input[id^=ttl-]", ttlError)
	must(t, edit.Fill("2h"))
	must(t, page.Keyboard().Press("Enter"))
	must(t, expect.Locator(page.GetByTestId("key-activity")).ToContainText("session 2h"))

	must(t, page.Locator("#up-name").Fill("mine"))
	must(t, page.Locator("#up-bearer").Fill("synthetic-secret"))
	must(t, page.GetByRole("button", playwright.PageGetByRoleOptions{Name: addServerButton}).Click())
	wantError("#up-url", "Enter a URL or a command. Enter the bearer token again, too.")
	must(t, expect.Locator(page.Locator("#up-name")).ToHaveValue("mine"))
	must(t, expect.Locator(page.Locator("#up-bearer")).ToHaveValue(""))
	html, err := page.Content()
	must(t, err)
	if strings.Contains(html, "synthetic-secret") {
		t.Error("the page repeats the bearer token")
	}
	must(t, page.Locator("#up-url").Fill(httpMCPUpstream(t)))
	must(t, page.Keyboard().Press("Enter"))
	server := page.GetByTestId("server").Filter(playwright.LocatorFilterOptions{HasText: "mine"})
	must(t, expect.Locator(server).ToBeVisible())
	if u, err := url.Parse(page.URL()); err != nil || u.Path != "/" {
		t.Errorf("the page ends at %s", page.URL())
	}
}
