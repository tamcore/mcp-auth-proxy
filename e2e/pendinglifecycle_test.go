//go:build e2e

package e2e

import (
	"testing"

	"github.com/mxschmitt/playwright-go"
)

// TestUISessionChangesRetireThePendingRequest checks that no request stays
// open beside a decision the owner made on the key itself.
func TestUISessionChangesRetireThePendingRequest(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	uiSetPushTarget(t, e, page)
	must(t, page.Locator("#label").Fill("notebook"))
	must(t, page.Locator("form[action='/portal/key'] button[type=submit]").Click())
	token, err := page.GetByTestId("token").TextContent()
	must(t, err)
	gotoPath(t, page, "/")
	sess := e.mcpClient(t, token)
	key, pending := page.GetByTestId("key"), page.GetByTestId("pending")
	block := func(push int) {
		t.Helper()
		if res := callTool(t, sess, echoTool, map[string]any{textArg: "hi"}); !res.IsError {
			t.Fatal("the call must be blocked")
		}
		e.ntfy.waitFor(t, push)
		gotoPath(t, page, "/")
		must(t, expect.Locator(pending).ToHaveCount(1))
	}
	press := func(act func(), activity string) {
		t.Helper()
		openManage(t, key)
		act()
		must(t, expect.Locator(key.GetByTestId("key-activity")).ToContainText(activity))
		gotoPath(t, page, "/")
		must(t, expect.Locator(pending).ToHaveCount(0))
	}

	block(1)
	stale := actionURL(t, e.ntfy, "Approve")
	press(func() { authorizeNow(t, key, echoOnly) }, "echo authorized until")
	resp, err := e.client.Post(stale, "", nil)
	must(t, err)
	_ = resp.Body.Close()
	if resp.StatusCode != 410 {
		t.Fatalf("superseded notification: status %d, want 410", resp.StatusCode)
	}

	press(func() { must(t, button(key, "End session for echo").Click()) }, "the next call needs a code")
	block(2)
	if next := actionURL(t, e.ntfy, "Approve"); next == stale {
		t.Fatal("the next blocked call reused the superseded request")
	}
}
