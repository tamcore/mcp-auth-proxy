//go:build e2e

package e2e

import (
	"fmt"
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"
)

// approveOf returns the Approve button of the request on the labelled key.
func approveOf(page playwright.Page, label string) playwright.Locator {
	card := page.Locator("[data-pending-id]").Filter(playwright.LocatorFilterOptions{
		Has: page.GetByTestId("pending-key").GetByText(label, playwright.LocatorGetByTextOptions{
			Exact: playwright.Bool(true)})})
	return card.Locator("form[action*='/approve/'] button")
}

type point struct{ x, y float64 }

func middle(t *testing.T, button playwright.Locator) point {
	t.Helper()
	box, err := button.BoundingBox()
	must(t, err)
	return point{box.X + box.Width/2, box.Y + box.Height/2}
}

// atWidths runs the test on a phone and on a desktop.
func atWidths(t *testing.T, test func(t *testing.T, width int)) {
	t.Helper()
	for _, width := range []int{320, 1280} {
		t.Run(fmt.Sprintf("%dpx", width), func(t *testing.T) { test(t, width) })
	}
}

// portalWithStoppedClock has many keys and open requests on the first labels,
// and time passes only when the test says so.
func portalWithStoppedClock(t *testing.T, width, open int, labels ...string) (*env, playwright.Page, []string) {
	t.Helper()
	e, page, tokens := uiPortalWithKeys(t, labels...)
	for _, token := range tokens[:open] {
		blockCall(t, e, token)
	}
	seedKeys(t, openStore(t, e), 0, 12, func(i int) string { return fmt.Sprintf("other %d", i) })
	must(t, page.SetViewportSize(width, 1600)) // all requests in sight, also on the phone
	must(t, page.Clock().PauseAt(time.Now().Add(time.Minute)))
	gotoPath(t, page, "/")
	must(t, expect.Locator(page.Locator("[data-pending-id]")).ToHaveCount(open))
	return e, page, tokens
}

func resultHeading(page playwright.Page) playwright.Locator {
	return page.GetByTestId("result").Locator("h1")
}

func TestUINewRequestLeavesTheOthersInPlace(t *testing.T) {
	atWidths(t, func(t *testing.T, width int) {
		e, page, tokens := portalWithStoppedClock(t, width, 1, "one", "two")
		before := middle(t, approveOf(page, "one"))
		blockCall(t, e, tokens[1])
		onePoll(t, page)
		must(t, expect.Locator(page.Locator("[data-pending-id]")).ToHaveCount(2))
		if after := middle(t, approveOf(page, "one")); after != before {
			t.Errorf("Approve moved from %v to %v", before, after)
		}
		posts := countPosts(page)
		added := middle(t, approveOf(page, "two")) // where the rest of the page was
		must(t, page.Mouse().Click(added.x, added.y))
		must(t, expect.Locator(page.Locator("[data-pending-moved]")).ToBeVisible())
		if n := posts.Load(); n != 0 {
			t.Fatalf("%d requests after a click on what just appeared", n)
		}
		must(t, page.Mouse().Click(before.x, before.y)) // did not move, so it works at once
		must(t, expect.Locator(resultHeading(page)).ToHaveText("Approved"))
		gotoPath(t, page, "/")
		must(t, expect.Locator(approveOf(page, "one")).ToHaveCount(0))
		must(t, expect.Locator(approveOf(page, "two")).ToHaveCount(1))
	})
}

func TestUIClickOnAVanishedRequestDecidesNothing(t *testing.T) {
	atWidths(t, func(t *testing.T, width int) {
		_, page, _ := portalWithStoppedClock(t, width, 3, "one", "two", "three")
		posts, note := countPosts(page), page.Locator("[data-pending-moved]")
		first := middle(t, approveOf(page, "one"))
		must(t, expect.Locator(note).ToBeHidden())
		must(t, postDecision(page, attr(t, page, "[data-pending-region] li:first-child form[action*='/deny/']", "action")))
		onePoll(t, page)
		must(t, expect.Locator(page.Locator("[data-pending-id]")).ToHaveCount(2))
		if now := middle(t, approveOf(page, "two")); now != first {
			t.Fatalf("the next request is at %v, not at the old place %v", now, first)
		}
		must(t, page.Mouse().Click(first.x, first.y))
		must(t, expect.Locator(note).ToBeVisible())
		rule := middle(t, page.Locator("[data-pending-region] form[action$='/allow'] button").First())
		must(t, page.Mouse().Click(rule.x, rule.y)) // Always allow of the request that moved up
		if n := posts.Load(); n != 0 {
			t.Fatalf("%d requests after a click on a request that went away", n)
		}

		must(t, page.Clock().RunFor(1100))
		must(t, page.Mouse().Click(first.x, first.y))
		must(t, expect.Locator(resultHeading(page)).ToHaveText("Approved"))
		gotoPath(t, page, "/")
		must(t, expect.Locator(approveOf(page, "two")).ToHaveCount(0))
		must(t, expect.Locator(approveOf(page, "three")).ToHaveCount(1))
	})
}

// TestUIPressDuringTheChangeDecidesNothing has the list change between the
// press and the release of the mouse button. The keyboard still works.
func TestUIPressDuringTheChangeDecidesNothing(t *testing.T) {
	atWidths(t, func(t *testing.T, width int) {
		_, page, _ := portalWithStoppedClock(t, width, 2, "one", "two")
		posts := countPosts(page)
		first := middle(t, approveOf(page, "one"))
		must(t, page.Mouse().Move(first.x, first.y))
		must(t, page.Mouse().Down())
		must(t, postDecision(page, attr(t, page, "[data-pending-region] li:first-child form[action*='/deny/']", "action")))
		onePoll(t, page)
		must(t, expect.Locator(page.Locator("[data-pending-id]")).ToHaveCount(1))
		must(t, page.Mouse().Up())
		if n := posts.Load(); n != 0 {
			t.Fatalf("%d requests after the release on another request", n)
		}
		must(t, approveOf(page, "two").Focus())
		must(t, page.Keyboard().Press("Enter"))
		must(t, expect.Locator(resultHeading(page)).ToHaveText("Approved"))
	})
}
