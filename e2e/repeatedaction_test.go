//go:build e2e

package e2e

import (
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"
)

const (
	approveAction, approvedTitle = "approve", "Approved"
	denyAction, deniedTitle      = "deny", "Denied"
)

// decideTwice double-clicks the only button that submits, while the answer
// waits, and returns the page's answer.
func decideTwice(t *testing.T, page playwright.Page, submit playwright.Locator, route string) {
	t.Helper()
	sent := make(chan playwright.Route, 4)
	must(t, page.Route(route, func(r playwright.Route) {
		if r.Request().Method() == "POST" {
			sent <- r
			return
		}
		_ = r.Continue()
	}))
	must(t, submit.Dblclick())
	first := nextRoute(t, sent, "the decision was not sent")
	select {
	case <-sent:
		t.Fatal("the second click sent the decision again")
	case <-time.After(300 * time.Millisecond):
	}
	must(t, first.Continue())
}

func TestUIDoubleClickDecidesOnce(t *testing.T) {
	e, page, tokens := uiPortalWithKeys(t, "one", "two", "three", "four")
	uiSetPushTarget(t, e, page)
	for i, tc := range []struct {
		path, result string
		signedLink   bool
	}{
		{approveAction, approvedTitle, false}, {denyAction, deniedTitle, false},
		{approveAction, approvedTitle, true}, {denyAction, deniedTitle, true},
	} {
		blockCall(t, e, tokens[i])
		gotoPath(t, page, "/")
		route := "**/" + tc.path + "/*"
		submit := page.Locator("[data-pending-region] form[action*='/deny/'] button")
		if tc.signedLink {
			e.ntfy.waitFor(t, i+1)
			label := "Deny"
			if tc.path == approveAction {
				label = "Approve"
			}
			gotoPath(t, page, actionURL(t, e.ntfy, label))
			submit = page.GetByTestId("result").Locator("form button")
		} else if tc.path == approveAction {
			route = "**/portal/pending/*/approve"
			submit = page.Locator("[data-pending-region] form[action$='/approve'] button")
		}
		decideTwice(t, page, submit, route)
		must(t, expect.Locator(page.GetByTestId("result").Locator("h1")).ToHaveText(tc.result))
	}
}

// TestUIRefreshKeepsASentDecision refreshes the list after a decision was sent.
// The answer goes to a frame, so that the portal stays open.
func TestUIRefreshKeepsASentDecision(t *testing.T) {
	e, page, tokens := uiPortalWithKeys(t, "one", "two")
	blockCall(t, e, tokens[0])
	gotoPath(t, page, "/")
	link := attr(t, page, "[data-pending-region] form[action$='/approve']", "action")
	approve := page.Locator("form[action='" + link + "']")
	sent := make(chan struct{}, 4)
	must(t, page.Route("**/portal/pending/*/approve", func(r playwright.Route) {
		sent <- struct{}{}
		_ = r.Fulfill(playwright.RouteFulfillOptions{Status: playwright.Int(200)})
	}))
	_, err := page.Evaluate(`() => {
  const frame = document.createElement("iframe");
  frame.name = "answer";
  document.body.append(frame);
}`)
	must(t, err)
	submit := func() {
		_, err := approve.Evaluate("(f) => { f.target = 'answer'; f.requestSubmit(); }", nil)
		must(t, err)
	}
	submit()
	select {
	case <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("the decision was not sent")
	}
	blockCall(t, e, tokens[1])
	onePoll(t, page)
	must(t, expect.Locator(page.Locator("[data-pending-id]")).ToHaveCount(2))
	submit()
	select {
	case <-sent:
		t.Fatal("the refreshed list sent the decision again")
	case <-time.After(300 * time.Millisecond):
	}
}
