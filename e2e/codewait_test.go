//go:build e2e

package e2e

import (
	"fmt"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

// TestUIOwnerAuthorizesDuringTheWaitByKeyboard uses up the codes of a key on a
// portal with many keys, on a phone and on a desktop.
func TestUIOwnerAuthorizesDuringTheWaitByKeyboard(t *testing.T) {
	for _, width := range []int{320, 1280} {
		t.Run(fmt.Sprintf("%dpx", width), func(t *testing.T) {
			e, page, tokens := uiPortalWithKeys(t, "guessed", "calm")
			seedKeys(t, openStore(t, e), 0, 12, func(i int) string { return fmt.Sprintf("other %d", i) })
			must(t, page.SetViewportSize(width, 800))
			sess := e.mcpClient(t, tokens[0])
			callTool(t, sess, echoTool, map[string]any{textArg: "x"})
			for range 3 {
				callTool(t, sess, "auth", map[string]any{"otp": "wrong"})
			}
			gotoPath(t, page, "/")
			must(t, expect.Locator(page.GetByTestId("key-wait")).ToHaveCount(1))
			key := page.GetByTestId("key").Filter(playwright.LocatorFilterOptions{Has: page.GetByTestId("key-wait")})
			must(t, expect.Locator(key).ToContainText("guessed"))
			must(t, expect.Locator(key.GetByTestId("key-wait")).ToContainText("Too many wrong one-time codes"))
			wantAllInSight(t, page, fmt.Sprintf("a waiting key at %dpx", width))

			must(t, key.GetByTestId("manage").Locator("> summary").Focus())
			must(t, page.Keyboard().Press("Enter"))
			wantStops(t, page, sessionChoices)
			must(t, page.Keyboard().Type("echo")) // chooses the option
			wantStops(t, page, authorizeButton)
			must(t, page.Keyboard().Press("Enter"))
			must(t, expect.Locator(page.GetByTestId("key-wait")).ToHaveCount(0))
			if res := callTool(t, sess, echoTool, map[string]any{textArg: "x"}); res.IsError {
				t.Errorf("the authorized key is still blocked: %q", textOf(res))
			}
		})
	}
}
