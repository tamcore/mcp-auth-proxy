//go:build e2e

package e2e

import (
	"net/url"
	"strings"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

const ttlError = "enter a duration in whole seconds from 1m to 168h, for example 4h or 90m"

func wantFieldError(t *testing.T, page playwright.Page, field, text string) {
	t.Helper()
	input := page.Locator(field)
	must(t, expect.Locator(input).ToBeFocused())
	must(t, expect.Locator(input).ToBeInViewport())
	must(t, expect.Locator(input).ToHaveAttribute("aria-invalid", "true"))
	must(t, expect.Locator(input).ToHaveAccessibleDescription(text))
}

func TestUIKeyFormErrorsKeepTheInput(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{Viewport: &playwright.Size{Width: 375, Height: 812}})
	uiAcceptInvite(t, page, logs, "alice")
	label, ttl := page.Locator("#label"), page.Locator("#ttl")
	private := page.Locator("section[aria-labelledby=create] input[value=private]")
	must(t, label.Fill("my phone"))
	must(t, ttl.Fill("30s"))
	must(t, private.Uncheck())
	must(t, page.GetByRole("button", playwright.PageGetByRoleOptions{Name: "Create key"}).Click())
	wantFieldError(t, page, "#ttl", ttlError)
	must(t, expect.Locator(ttl).ToHaveValue("30s"))
	must(t, expect.Locator(label).ToHaveValue("my phone"))
	must(t, expect.Locator(private).Not().ToBeChecked())
	must(t, ttl.Fill("30m"))
	must(t, page.Keyboard().Press("Enter"))
	must(t, expect.Locator(page.GetByTestId("new-key")).ToBeVisible())

	openManage(t, page.GetByTestId("key"))
	must(t, page.GetByText("Edit session TTL").Click())
	const editTTL = "input[id^=ttl-]"
	must(t, page.Locator(editTTL).Fill("30s"))
	must(t, page.Keyboard().Press("Enter"))
	wantFieldError(t, page, editTTL, ttlError)
	must(t, page.Locator(editTTL).Fill("2h"))
	must(t, page.Keyboard().Press("Enter"))
	must(t, expect.Locator(page.GetByTestId("key-activity")).ToContainText("session 2h"))
}

func TestUIServerFormErrorsKeepTheInput(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{Viewport: &playwright.Size{Width: 375, Height: 812}})
	uiAcceptInvite(t, page, logs, "alice")
	must(t, page.Locator("#up-name").Fill("mine"))
	must(t, page.Locator("#up-bearer").Fill("synthetic-secret"))
	must(t, page.GetByRole("button", playwright.PageGetByRoleOptions{Name: addServerButton}).Click())
	wantFieldError(t, page, "#up-url",
		"Enter a URL or a command. Enter again what can have a secret: the bearer token.")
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
		t.Error("the page does not end on the portal")
	}
}
