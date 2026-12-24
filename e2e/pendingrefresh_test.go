//go:build e2e

package e2e

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

const pendingPoll = "**/portal/pending"

// uiPortalWithKeys logs alice in with one key per label and returns the
// tokens. The page clock is under the test's control.
func uiPortalWithKeys(t *testing.T, labels ...string) (*env, playwright.Page, []string) {
	t.Helper()
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	tokens := make([]string, 0, len(labels))
	for _, label := range labels {
		tokens = append(tokens, uiNewToken(t, page, label))
	}
	must(t, page.Clock().Install())
	gotoPath(t, page, "/")
	return e, page, tokens
}

func blockCall(t *testing.T, e *env, token string) {
	t.Helper()
	if res := callTool(t, e.mcpClient(t, token), echoTool, map[string]any{textArg: "hi"}); !res.IsError {
		t.Fatal("the call must be blocked")
	}
}

func onePoll(t *testing.T, page playwright.Page) {
	t.Helper()
	must(t, page.Clock().RunFor(5100))
}

// postDecision sends a signed decision. Its error never has the link.
func postDecision(page playwright.Page, link string) error {
	resp, err := page.Request().Post(link)
	if err != nil {
		return errors.New("the decision was not sent")
	}
	defer func() { _ = resp.Dispose() }()
	if !resp.Ok() {
		return fmt.Errorf("the decision was answered with %d", resp.Status())
	}
	return nil
}

func TestFailedDecisionNeverShowsTheLink(t *testing.T) {
	e, _ := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	gone := httptest.NewServer(http.NotFoundHandler())
	refused := gone.URL + "/deny/c1?sig=synthetic-signature"
	for range 2 { // answered with 404, then without a server
		err := postDecision(page, refused)
		if err == nil || strings.Contains(err.Error(), "synthetic") || strings.Contains(err.Error(), "/deny/") {
			t.Error("the error is missing or shows the link")
		}
		gone.Close()
	}
}

func TestUIPendingListStaysCurrentDuringEditing(t *testing.T) {
	e, page, tokens := uiPortalWithKeys(t, "one", "two")
	cards, news := page.Locator("[data-pending-id]"), page.Locator("[data-pending-news]")
	draft := page.Locator("#label")
	openManage(t, page.GetByTestId("key").First())
	must(t, page.GetByTestId("key").First().GetByText("Edit session TTL").Click())
	must(t, draft.Fill("half a la"))
	must(t, draft.Focus())

	blockCall(t, e, tokens[0]) // while a field has the focus and a section is open
	onePoll(t, page)
	must(t, expect.Locator(cards).ToHaveCount(1))
	must(t, expect.Locator(news).ToHaveText("1 new authorization request. 1 open."))
	must(t, expect.Locator(draft).ToBeFocused())
	must(t, page.Keyboard().Type("bel"))

	_, err := page.Evaluate("() => document.activeElement.blur()")
	must(t, err)
	must(t, postDecision(page, attr(t, page, "[data-pending-region] form[action*='/deny/']", "action")))
	onePoll(t, page)
	must(t, expect.Locator(cards).ToHaveCount(0))
	must(t, expect.Locator(news).ToHaveText("Authorization requests changed. None open."))

	must(t, page.Locator("[data-tools=echo]").Click())
	blockCall(t, e, tokens[1]) // while a dialog is open
	onePoll(t, page)
	must(t, expect.Locator(cards).ToHaveCount(1))
	must(t, expect.Locator(page.Locator("#tools-dialog")).ToBeVisible())
	must(t, page.Keyboard().Press("Escape"))
	must(t, expect.Locator(draft).ToHaveValue("half a label"))
	must(t, expect.Locator(page.GetByTestId("key").First().Locator("details[open]")).ToHaveCount(2))
}

func TestUISignOutElsewhereEndsAStalePage(t *testing.T) {
	_, page, _ := uiPortalWithKeys(t, "one")
	other, err := page.Context().NewPage()
	must(t, err)
	gotoPath(t, other, "/settings")
	must(t, clickButton(other, logoutButton))
	must(t, expect.Locator(page.GetByTestId("key")).ToHaveCount(1))
	onePoll(t, page)
	must(t, expect.Locator(page.Locator("form[action='/login']")).ToBeVisible())
	must(t, expect.Locator(page.Locator("input[name=next]")).ToHaveValue("/"))
}

func TestUIPendingPollSurvivesFailures(t *testing.T) {
	e, page, tokens := uiPortalWithKeys(t, "one")
	offline := page.Locator("[data-pending-offline]")
	draft := page.Locator("#label")
	must(t, draft.Fill("draft"))
	for name, answer := range map[string]func(playwright.Route) error{
		"no connection": func(r playwright.Route) error { return r.Abort() },
		"server error":  func(r playwright.Route) error { return fulfill(r, 500, `{"error":"x"}`) },
	} {
		must(t, page.Route(pendingPoll, func(r playwright.Route) { _ = answer(r) }))
		onePoll(t, page)
		must(t, expect.Locator(offline).ToBeVisible())
		must(t, expect.Locator(offline).ToContainText("may be out of date"))
		must(t, page.Unroute(pendingPoll))
		onePoll(t, page)
		must(t, expect.Locator(offline).ToBeHidden())
		must(t, expect.Locator(draft).ToBeFocused())
		if t.Failed() {
			t.Fatal(name)
		}
	}
	blockCall(t, e, tokens[0])
	onePoll(t, page)
	must(t, expect.Locator(page.Locator("[data-pending-id]")).ToHaveCount(1))
	must(t, expect.Locator(draft).ToHaveValue("draft"))
}

// emptyList is the answer for the page's own login without open requests.
func emptyList(t *testing.T, page playwright.Page) string {
	t.Helper()
	const region = "[data-pending-region]"
	rev, view := attr(t, page, region, "data-rev"), attr(t, page, region, "data-view")
	return `{"ids":[],"rev":"` + rev + `","view":"` + view + `"}`
}

func TestUIPendingPollNeverOverlapsAndRestsWhileHidden(t *testing.T) {
	_, page, _ := uiPortalWithKeys(t, "one")
	polls := make(chan playwright.Route, 64)
	must(t, page.Route(pendingPoll, func(r playwright.Route) { polls <- r }))
	onePoll(t, page)
	first := nextRoute(t, polls, "the first check does not start")
	onePoll(t, page) // the first check still waits
	if n := len(polls); n != 0 {
		t.Fatalf("%d checks started beside a running one", n)
	}
	must(t, fulfill(first, 200, emptyList(t, page)))

	setHidden(t, page, true)
	must(t, page.Clock().RunFor(60_000))
	if n := len(polls); n != 0 {
		t.Fatalf("%d checks while the tab was hidden", n)
	}
	setHidden(t, page, false) // checks at once, without waiting for the interval
	must(t, fulfill(nextRoute(t, polls, "the return starts no check"), 200, emptyList(t, page)))
}

func setHidden(t *testing.T, page playwright.Page, hidden bool) {
	t.Helper()
	_, err := page.Evaluate(`(hidden) => {
  Object.defineProperty(document, "hidden", { value: hidden, configurable: true });
  document.dispatchEvent(new Event("visibilitychange"));
}`, hidden)
	must(t, err)
}
