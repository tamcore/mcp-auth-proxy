//go:build e2e

package e2e

import (
	"testing"

	"github.com/mxschmitt/playwright-go"
)

func TestUISavingAnUneditedTTLKeepsIt(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	must(t, page.Locator("#label").Fill("notebook"))
	must(t, page.Locator("#ttl").Fill("90s"))
	must(t, page.Locator("form[action='/portal/key'] button[type=submit]").Click())
	gotoPath(t, page, "/")
	key := page.GetByTestId("key")
	activity := key.GetByTestId("key-activity")
	must(t, expect.Locator(activity).ToContainText("session 1m30s"))
	const edited = "1h5s"
	for _, step := range []struct{ fill, want string }{{"", "1m30s"}, {edited, edited}, {"", edited}} {
		openManage(t, key)
		must(t, key.GetByText("Edit session TTL").Click())
		if step.fill != "" {
			must(t, key.Locator("input[name=ttl]").Fill(step.fill))
		}
		resp, err := page.ExpectResponse("**/portal/key/ttl", func() error {
			return key.GetByRole("button", playwright.LocatorGetByRoleOptions{Name: "Save TTL"}).Click()
		})
		must(t, err)
		if resp.Status() != 303 {
			t.Fatalf("save %q: status %d", step.fill, resp.Status())
		}
		must(t, expect.Locator(activity).ToContainText("session "+step.want))
		must(t, expect.Locator(activity).Not().ToContainText("(default)"))
		must(t, expect.Locator(key.Locator("input[name=ttl]")).ToHaveValue(step.want))
	}
}
