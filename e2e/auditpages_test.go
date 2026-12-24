//go:build e2e

package e2e

import (
	"fmt"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

// TestUIAuditPagesByKeyboardOnPhoneAndDesktop pages through more than one page
// of calls with the keyboard.
func TestUIAuditPagesByKeyboardOnPhoneAndDesktop(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	token := uiNewToken(t, page, "notebook")
	gotoPath(t, page, "/")
	openManage(t, page.GetByTestId("key"))
	must(t, page.GetByTestId("key").GetByRole("button",
		playwright.LocatorGetByRoleOptions{Name: "Authorize now"}).Click())
	sess := e.mcpClient(t, token)
	const calls = 103
	for i := range calls {
		if res := callTool(t, sess, echoTool, map[string]any{textArg: fmt.Sprintf("call-%03d", i)}); res.IsError {
			t.Fatal(textOf(res))
		}
	}
	rows := page.GetByTestId("audit-row")
	older := page.GetByRole("link", playwright.PageGetByRoleOptions{Name: "Older calls"})
	newest := page.GetByRole("link", playwright.PageGetByRoleOptions{Name: "Newest calls"})
	for _, width := range []int{375, 1280} {
		must(t, page.SetViewportSize(width, 800))
		gotoPath(t, page, "/portal/audit")
		must(t, expect.Locator(rows).ToHaveCount(100))
		must(t, expect.Locator(rows.First()).ToContainText("call-102"))
		must(t, expect.Locator(rows.First().GetByTestId("audit-outcome")).ToHaveText("success"))
		must(t, expect.Locator(newest).ToHaveCount(0))
		must(t, older.Focus())
		must(t, page.Keyboard().Press("Enter"))
		must(t, expect.Locator(rows).ToHaveCount(calls-100))
		must(t, expect.Locator(rows.Last()).ToContainText("call-000"))
		must(t, expect.Locator(older).ToHaveCount(0))
		fits, err := page.Evaluate("() => document.documentElement.scrollWidth <= document.documentElement.clientWidth")
		must(t, err)
		if fits != true {
			t.Errorf("the page scrolls sideways at %dpx", width)
		}
		must(t, newest.Focus())
		must(t, page.Keyboard().Press("Enter"))
		must(t, expect.Locator(rows).ToHaveCount(100))
	}
}
