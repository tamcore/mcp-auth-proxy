//go:build e2e

package e2e

import (
	"fmt"
	"maps"
	"slices"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

// contrastOf paints the backgrounds behind an element and then its text color
// on a canvas, and returns the WCAG contrast ratio of the two. pseudo selects
// the text of a pseudo-element.
const contrastOf = `(el, pseudo) => {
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
  const text = paint(getComputedStyle(el, pseudo).color);
  return (Math.max(back, text) + 0.05) / (Math.min(back, text) + 0.05);
}`

const minTextContrast = 4.5

func wantContrast(t *testing.T, name string, el playwright.Locator) {
	t.Helper()
	wantContrastOf(t, name, el, nil)
}

func wantContrastOf(t *testing.T, name string, el playwright.Locator, pseudo any) {
	t.Helper()
	must(t, expect.Locator(el).ToBeVisible())
	got, err := el.Evaluate(contrastOf, pseudo)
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
	page := newPage(t, e, playwright.BrowserNewContextOptions{Viewport: &playwright.Size{Width: 1280, Height: 800}})
	uiAcceptInvite(t, page, logs, "alice")
	blockCall(t, e, uiNewToken(t, page, "notebook"))
	anonymous := newPage(t, e, playwright.BrowserNewContextOptions{})
	for _, scheme := range []*playwright.ColorScheme{playwright.ColorSchemeLight, playwright.ColorSchemeDark} {
		media := playwright.PageEmulateMediaOptions{ColorScheme: scheme}
		must(t, page.EmulateMedia(media))
		must(t, anonymous.EmulateMedia(media))

		gotoPath(t, anonymous, "/login")
		wantOneHeading(t, anonymous, "/login")
		wantContrast(t, "divider", anonymous.GetByText("or", playwright.PageGetByTextOptions{Exact: playwright.Bool(true)}))

		for _, path := range []string{"/", settingsPage, auditPath, whitelistPath + "?add=1"} {
			gotoPath(t, page, path)
			wantOneHeading(t, page, path)
		}
		gotoPath(t, page, "/")
		link := page.GetByRole("link", playwright.PageGetByRoleOptions{Name: settingsLink})
		wantContrast(t, "link in the text", link)
		wantContrast(t, "Deny", button(page.GetByTestId("pending"), "Deny"))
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
		ToHaveAttribute("content", "width=device-width, initial-scale=1, viewport-fit=cover"))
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

// markControls gives each control in main that Tab must reach a name without
// any of its content, and returns the names. A radio group is one stop: its
// checked button.
const markControls = `() => [...document.querySelectorAll(
    "main :is(a[href], button, input, select, textarea, summary, [tabindex]):not([type=hidden], [tabindex='-1'])")]
  .filter((el) => el.checkVisibility() && !el.disabled)
  .filter((el) => el.type !== "radio" || el.checked || !el.form.querySelector('[name="' + el.name + '"]:checked'))
  .map((el, i) => (el.dataset.testControl = i + " " + el.tagName.toLowerCase() + (el.type ? ":" + el.type : "")))`

// tabbedControl returns the name of the focused control and whether its focus
// ring shows. Outside main it returns null.
const tabbedControl = `() => {
  const el = document.activeElement;
  if (!el.closest("main")) return null;
  const { outlineStyle, outlineWidth } = getComputedStyle(el);
  const ring = outlineStyle !== "none" && parseFloat(outlineWidth) > 0;
  return { name: el.dataset.testControl || "unmarked control", ring };
}`

// missedControls tabs through the page and returns the controls that did not
// get the focus or that showed no focus ring.
func missedControls(t *testing.T, page playwright.Page) []string {
	t.Helper()
	marked, err := page.Evaluate(markControls)
	must(t, err)
	names, ok := marked.([]any)
	if !ok || len(names) == 0 {
		t.Fatal("the page has no controls")
	}
	missed := map[string]bool{}
	for _, name := range names {
		missed[fmt.Sprint(name)] = true
	}
	for range 2*len(names) + 20 { // date inputs take several stops
		must(t, page.Keyboard().Press("Tab"))
		focused, err := page.Evaluate(tabbedControl)
		must(t, err)
		if control, ok := focused.(map[string]any); ok && control["ring"] == true {
			delete(missed, fmt.Sprint(control["name"]))
		}
	}
	return slices.Sorted(maps.Keys(missed))
}

// TestUIKeyboardAndNarrowReflow uses a desktop window and the width that 200%
// zoom leaves of a 640px window. The portal has a key, an open request and an
// open disclosure.
func TestUIKeyboardAndNarrowReflow(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	token := uiNewToken(t, page, "notebook")
	if res := callTool(t, e.mcpClient(t, token), echoTool, map[string]any{textArg: "hi"}); !res.IsError {
		t.Fatal("the call must be blocked")
	}
	for _, width := range []int{320, 1280} {
		must(t, page.SetViewportSize(width, 480))
		for _, path := range []string{"/", settingsPage, auditPath} {
			gotoPath(t, page, path)
			overflow, err := page.Evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
			must(t, err)
			if overflow != 0 {
				t.Errorf("%s at %dpx: the page is %v px wider than the window", path, width, overflow)
			}
		}
		gotoPath(t, page, "/")
		must(t, expect.Locator(page.GetByTestId("pending")).ToBeVisible())
		openManage(t, page.GetByTestId("key"))
		must(t, page.GetByText("Edit networks").Click())
		if missed := missedControls(t, page); len(missed) != 0 {
			t.Errorf("%dpx: no visible focus on %q", width, missed)
		}
	}

	gotoPath(t, page, "/")
	_, err := page.Evaluate(`() => {
  document.querySelector("#label").addEventListener("focus", (e) => e.target.blur());
  document.querySelector("#ttl").style.outline = "none";
}`)
	must(t, err)
	if missed := missedControls(t, page); len(missed) != 2 {
		t.Errorf("a skipped control and one without a ring are reported as %q", missed)
	}
}
