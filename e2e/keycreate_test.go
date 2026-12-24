//go:build e2e

package e2e

import (
	"fmt"
	"regexp"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

const submitKeyForm = "form[action='/portal/key'] button[type=submit]"

func uiNewToken(t *testing.T, page playwright.Page, label string) string {
	t.Helper()
	must(t, page.Locator("#label").Fill(label))
	must(t, page.Locator(submitKeyForm).Click())
	token, err := page.GetByTestId("token").TextContent()
	must(t, err)
	return token
}

// TestUIFirstCallKeepsTheNewKeyOnScreen leaves the token open during the
// client's first blocked call, as a new user does.
func TestUIFirstCallKeepsTheNewKeyOnScreen(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	token := uiNewToken(t, page, "notebook")
	navigations := 0
	page.OnFrameNavigated(func(playwright.Frame) { navigations++ })
	must(t, page.Locator("#up-name").Fill("half-typed"))
	must(t, page.Locator("#up-name").Focus())

	if res := callTool(t, e.mcpClient(t, token), echoTool, map[string]any{textArg: "hi"}); !res.IsError {
		t.Fatal("the call must be blocked")
	}
	must(t, expect.Locator(page.GetByTestId("pending")).ToBeVisible(
		playwright.LocatorAssertionsToBeVisibleOptions{Timeout: playwright.Float(12000)}))
	must(t, expect.Locator(page.GetByTestId("token")).ToHaveText(token))
	must(t, expect.Locator(page.Locator("#up-name")).ToBeFocused())
	must(t, expect.Locator(page.Locator("#up-name")).ToHaveValue("half-typed"))
	expiry := page.GetByTestId("pending").Locator("time").First()
	must(t, expect.Locator(expiry).ToHaveAttribute("title", regexp.MustCompile(` UTC$`)))
	if navigations != 0 {
		t.Fatalf("the page navigated %d times", navigations)
	}
	gotoPath(t, page, "/")
	must(t, expect.Locator(page.GetByTestId("key")).ToHaveCount(1))
}

func TestUIRefreshAndBackNeverRepeatACreate(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	gotoPath(t, page, "/")
	must(t, page.Locator("#label").Fill("twice"))
	must(t, page.Locator(submitKeyForm).Dblclick())
	must(t, expect.Locator(page.GetByTestId("key")).ToHaveCount(1))

	uiNewToken(t, page, "notebook")
	must(t, expect.Locator(page.GetByTestId("key")).ToHaveCount(2))
	_, err := page.Reload()
	must(t, err)
	must(t, expect.Locator(page.GetByTestId("token-gone")).ToContainText("notebook"))
	must(t, expect.Locator(page.GetByTestId("token")).ToHaveCount(0))
	must(t, expect.Locator(page.GetByTestId("key")).ToHaveCount(2))

	uiNewToken(t, page, "tablet")
	gotoPath(t, page, "/settings")
	_, err = page.GoBack()
	must(t, err)
	must(t, expect.Locator(page.GetByTestId("token")).ToHaveCount(0))
	must(t, expect.Locator(page.GetByTestId("key")).ToHaveCount(3))
}

// TestUINewKeyBesideAnApprovalCard keeps a new token on the screen while its
// first request appears above it, on a phone and on a desktop.
func TestUINewKeyBesideAnApprovalCard(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	cards, keys := page.Locator("[data-pending-id]"), page.GetByTestId("key")
	for i, width := range []int{375, 1280} {
		must(t, page.SetViewportSize(width, 800))
		gotoPath(t, page, "/")
		token := uiNewToken(t, page, fmt.Sprintf("notebook-%d", width))
		copyToken := page.Locator("[data-one-time] [data-copy]").First()
		must(t, copyToken.Focus())
		if res := callTool(t, e.mcpClient(t, token), echoTool, map[string]any{textArg: "hi"}); !res.IsError {
			t.Fatal("the call must be blocked")
		}
		must(t, expect.Locator(cards).ToHaveCount(i+1,
			playwright.LocatorAssertionsToHaveCountOptions{Timeout: playwright.Float(12000)}))
		must(t, expect.Locator(copyToken).ToBeFocused())
		must(t, expect.Locator(page.GetByTestId("token")).ToHaveText(token))
		problems, err := page.Evaluate(cardProblems)
		must(t, err)
		if problems != "" {
			t.Errorf("%dpx: %v", width, problems)
		}
		must(t, expect.Locator(cards.First()).ToContainText(fmt.Sprintf("notebook-%d", width)))
		_, err = page.Reload()
		must(t, err)
		must(t, expect.Locator(page.GetByTestId("token")).ToHaveCount(0))
		must(t, expect.Locator(cards).ToHaveCount(i+1))
		must(t, expect.Locator(keys).ToHaveCount(i+1))
	}
}
