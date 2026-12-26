//go:build e2e

package e2e

import (
	"testing"

	"github.com/mxschmitt/playwright-go"
)

// The same five destinations should be reachable without scrolling the
// navigation, even after scrolling to the last control on a phone.
func TestUIResponsiveNavigation(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	nav := page.Locator("nav[aria-label=Main]")
	must(t, expect.Locator(nav.Locator("a")).ToHaveCount(5))
	for _, width := range []int{320, 390, 768, 896, 1280} {
		must(t, page.SetViewportSize(width, 640))
		must(t, page.Locator("#up-url").Focus())
		ok, err := nav.Evaluate(`nav => {
  const box = nav.getBoundingClientRect();
  const field = document.activeElement.getBoundingClientRect();
  const mobile = innerWidth < 896;
  return (mobile ? box.bottom === innerHeight && field.bottom <= box.top
                 : box.right <= field.left)
    && [...nav.children].every(link => {
      const r = link.getBoundingClientRect();
      return r.left >= 0 && r.right <= innerWidth && r.top >= 0 && r.bottom <= innerHeight
        && (!mobile || (r.width >= 44 && r.height >= 44));
    });
}`, nil)
		must(t, err)
		if ok != true {
			t.Errorf("navigation obscured, undersized, or over the active field at %dpx", width)
		}
	}
}
