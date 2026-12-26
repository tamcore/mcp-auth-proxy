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

// Simulate a landscape phone with a cutout and a Home indicator.
func TestUISafeArea(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{Viewport: &playwright.Size{Width: 844, Height: 390}})
	cdp, err := page.Context().NewCDPSession(page)
	must(t, err)
	_, err = cdp.Send("Emulation.setSafeAreaInsetsOverride", map[string]any{
		"insets": map[string]int{"left": 47, "right": 47, "bottom": 21},
	})
	must(t, err)
	uiAcceptInvite(t, page, logs, "alice")
	ok, err := page.Evaluate(`() => {
  const box = selector => document.querySelector(selector).getBoundingClientRect();
  const bar = box(".destinations");
  const inside = selector => box(selector).left >= 47 && box(selector).right <= innerWidth - 47;
  return bar.bottom === innerHeight && box(".destinations a").bottom <= innerHeight - 21
    && ["header .brand", ".appearance", "h1", ".destinations a:first-child",
        ".destinations a:last-child"].every(inside);
}`)
	must(t, err)
	if ok != true {
		t.Error("the tab bar must reach the bottom and controls must stay inside the safe area")
	}

	// Populate the audit log and open the rule editor so every tab scrolls.
	seedActivity(t, openStore(t, e))
	tabs, err := page.Locator(".destinations a").All()
	must(t, err)
	for _, tab := range tabs {
		path, err := tab.GetAttribute("href")
		must(t, err)
		if path == whitelistPath {
			path += "?add=1"
		}
		gotoPath(t, page, path)
		visible, err := page.Evaluate(`() => {
  window.scrollTo(0, document.documentElement.scrollHeight);
  const last = document.querySelector("main > :last-child").getBoundingClientRect();
  const bar = document.querySelector(".destinations").getBoundingClientRect();
  return last.bottom + 16 <= bar.top;
}`)
		must(t, err)
		if visible != true {
			t.Errorf("%s: expected at least 16px between the last content and the tab bar", path)
		}
	}
}
