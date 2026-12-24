//go:build e2e

package e2e

import (
	"testing"

	"github.com/mxschmitt/playwright-go"
)

// contrastOf paints the backgrounds behind an element and then its text color
// on a canvas, and returns the WCAG contrast ratio of the two.
const contrastOf = `(el) => {
  const ctx = document.createElement("canvas").getContext("2d", { willReadFrequently: true });
  const paint = (color) => {
    ctx.fillStyle = color;
    ctx.fillRect(0, 0, 1, 1);
    const [r, g, b] = [...ctx.getImageData(0, 0, 1, 1).data].map((v) => {
      const c = v / 255;
      return c <= 0.04045 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4;
    });
    return 0.2126 * r + 0.7152 * g + 0.0722 * b;
  };
  const layers = [];
  for (let e = el; e; e = e.parentElement) layers.unshift(getComputedStyle(e).backgroundColor);
  let back = paint("white");
  for (const layer of layers) back = paint(layer);
  const text = paint(getComputedStyle(el).color);
  return (Math.max(back, text) + 0.05) / (Math.min(back, text) + 0.05);
}`

const minTextContrast = 4.5

func wantContrast(t *testing.T, name string, el playwright.Locator) {
	t.Helper()
	must(t, expect.Locator(el).ToBeVisible())
	got, err := el.Evaluate(contrastOf, nil)
	must(t, err)
	ratio, ok := got.(float64)
	if whole, isInt := got.(int); isInt {
		ratio, ok = float64(whole), true
	}
	if !ok || ratio < minTextContrast {
		t.Errorf("%s: contrast %v, want at least %v", name, got, minTextContrast)
	}
}

func wantOneHeading(t *testing.T, page playwright.Page, path string) {
	t.Helper()
	must(t, expect.Locator(page.Locator("h1:visible")).ToHaveCount(1))
	first, err := page.Locator("h1, h2, h3").First().Evaluate("(h) => h.tagName", nil)
	must(t, err)
	if first != "H1" {
		t.Errorf("%s: the first heading is %v", path, first)
	}
}

func TestUIHeadingsLinksAndContrastInBothThemes(t *testing.T) {
	e, logs := startMultiUserEnvAt(t, "localhost")
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	anonymous := newPage(t, e, playwright.BrowserNewContextOptions{})
	for _, scheme := range []*playwright.ColorScheme{playwright.ColorSchemeLight, playwright.ColorSchemeDark} {
		media := playwright.PageEmulateMediaOptions{ColorScheme: scheme}
		must(t, page.EmulateMedia(media))
		must(t, anonymous.EmulateMedia(media))

		gotoPath(t, anonymous, "/login")
		wantOneHeading(t, anonymous, "/login")
		wantContrast(t, "divider", anonymous.GetByText("or", playwright.PageGetByTextOptions{Exact: playwright.Bool(true)}))

		for _, path := range []string{"/", "/settings", auditPath} {
			gotoPath(t, page, path)
			wantOneHeading(t, page, path)
		}
		gotoPath(t, page, "/")
		link := page.GetByRole("link", playwright.PageGetByRoleOptions{Name: "Set one in Settings"})
		wantContrast(t, "link in the text", link)
		must(t, expect.Locator(link).ToHaveCSS("text-decoration-line", "underline"))
	}
}

func TestUIInstalledAppKeepsZoom(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	must(t, page.AddInitScript(playwright.Script{Content: playwright.String(`
Object.defineProperty(navigator, "standalone", { value: true });
const match = window.matchMedia.bind(window);
window.matchMedia = (q) => q.includes("standalone") ? { matches: true, addEventListener() {} } : match(q);`)}))
	uiAcceptInvite(t, page, logs, "alice")
	must(t, expect.Locator(page.Locator("meta[name=viewport]")).
		ToHaveAttribute("content", "width=device-width, initial-scale=1"))
	suppressed, err := page.Evaluate(`() => {
  const gesture = new Event("gesturestart", { bubbles: true, cancelable: true });
  document.body.dispatchEvent(gesture);
  return gesture.defaultPrevented;
}`)
	must(t, err)
	if suppressed != false {
		t.Error("the installed app must not suppress the zoom gesture")
	}
}

// TestUIKeyboardAndNarrowReflow uses the width that 200% zoom leaves of a
// 640px window, and tabs through the whole portal.
func TestUIKeyboardAndNarrowReflow(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{Viewport: &playwright.Size{Width: 320, Height: 480}})
	uiAcceptInvite(t, page, logs, "alice")
	uiNewToken(t, page, "notebook")
	for _, path := range []string{"/", "/settings", auditPath} {
		gotoPath(t, page, path)
		overflow, err := page.Evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
		must(t, err)
		if overflow != 0 {
			t.Errorf("%s: the page is %v px wider than the window", path, overflow)
		}
	}
	gotoPath(t, page, "/")
	focusable, err := page.Locator("main :is(a, button, input, select, summary):visible:enabled").Count()
	must(t, err)
	reached := map[any]bool{}
	for range focusable + 20 {
		must(t, page.Keyboard().Press("Tab"))
		got, err := page.Evaluate(`() => {
  const el = document.activeElement;
  if (!el.closest("main")) return null;
  const style = getComputedStyle(el);
  const at = [...document.querySelectorAll("*")].indexOf(el);
  return style.outlineStyle === "none" || !parseFloat(style.outlineWidth) ? "no focus ring: " + el.outerHTML : at;
}`)
		must(t, err)
		if msg, bad := got.(string); bad {
			t.Error(msg)
		} else if got != nil {
			reached[got] = true
		}
	}
	if len(reached) < focusable {
		t.Errorf("Tab reached %d of %d controls", len(reached), focusable)
	}
}
