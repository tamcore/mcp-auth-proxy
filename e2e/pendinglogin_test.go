//go:build e2e

package e2e

import (
	"fmt"
	"regexp"
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"
)

const bobName, bobPassword = "bob", "bob-password-1"

// twoUsers gives alice and bob a key each. The page shows alice's portal with
// her new token, which she did not copy yet.
func twoUsers(t *testing.T) (e *env, alice playwright.Page, aliceToken, bobToken string) {
	t.Helper()
	e, logs := startMultiUserEnv(t)
	bob := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, bob, logs, bobName)
	bobToken = uiNewToken(t, bob, "key-of-bob")
	alice = newPage(t, e, playwright.BrowserNewContextOptions{})
	must(t, alice.Clock().Install())
	uiAcceptInvite(t, alice, logs, "alice")
	return e, alice, uiNewToken(t, alice, "key-of-alice"), bobToken
}

// twoUserPortal returns alice's page. With requests, both users have an open
// one.
func twoUserPortal(t *testing.T, withRequests bool) playwright.Page {
	t.Helper()
	e, alice, aliceToken, bobToken := twoUsers(t)
	if withRequests {
		blockCall(t, e, aliceToken)
		onePoll(t, alice)
		must(t, expect.Locator(alice.Locator("[data-pending-id]")).ToHaveCount(1))
		blockCall(t, e, bobToken)
	}
	must(t, expect.Locator(alice.GetByTestId("new-key")).ToBeVisible())
	return alice
}

// switchLogin replaces the login of the browser in another tab. An empty user
// only signs out.
func switchLogin(t *testing.T, page playwright.Page, user string) {
	t.Helper()
	must(t, page.Context().ClearCookies())
	if user == "" {
		return
	}
	other, err := page.Context().NewPage()
	must(t, err)
	gotoPath(t, other, "/login")
	must(t, other.Locator("#username").Fill(user))
	must(t, other.Locator("#password").Fill(bobPassword))
	must(t, clickButton(other, "Log in"))
	must(t, expect.Locator(other.GetByTestId("username")).ToHaveText(user))
	must(t, other.Close())
}

func wantOnlyBob(t *testing.T, page playwright.Page) {
	t.Helper()
	must(t, expect.Locator(page.GetByTestId("username")).ToHaveText(bobName))
	must(t, expect.Page(page).ToHaveURL(regexp.MustCompile("/$")))
	must(t, expect.Locator(page.GetByText("key-of-alice")).ToHaveCount(0))
	must(t, expect.Locator(page.GetByTestId("new-key")).ToHaveCount(0))
}

func TestUIAnotherLoginReplacesTheStalePage(t *testing.T) {
	for _, withRequests := range []bool{false, true} {
		t.Run(fmt.Sprintf("open requests %v", withRequests), func(t *testing.T) {
			page := twoUserPortal(t, withRequests)
			switchLogin(t, page, bobName)
			onePoll(t, page)
			wantOnlyBob(t, page)
		})
	}
}

// TestUILoginChangeBetweenTheTwoRequests holds the second request of a check,
// which fetches the new cards, until the login has changed.
func TestUILoginChangeBetweenTheTwoRequests(t *testing.T) {
	for _, user := range []string{bobName, ""} {
		t.Run("login "+user, func(t *testing.T) {
			page := twoUserPortal(t, true)
			must(t, page.Route(pendingPoll, func(r playwright.Route) { // a changed list for the same login
				view, _ := page.Locator("[data-pending-region]").GetAttribute("data-view")
				_ = fulfill(r, 200, `{"ids":[],"rev":"changed","view":"`+view+`"}`)
			}))
			held := make(chan playwright.Route, 1)
			must(t, page.Route(regexp.MustCompile(`:\d+/$`), func(r playwright.Route) {
				if r.Request().ResourceType() != "fetch" {
					_ = r.Continue()
					return
				}
				held <- r
			}))
			onePoll(t, page)
			region := nextRoute(t, held, "the new cards are not fetched")
			switchLogin(t, page, user)
			must(t, region.Continue())
			if user == "" {
				must(t, expect.Locator(page.Locator("form[action='/login']")).ToBeVisible())
				must(t, expect.Locator(page.GetByText("key-of-alice")).ToHaveCount(0))
				return
			}
			wantOnlyBob(t, page)
		})
	}
}

func TestUIPopulatedPortalFitsWithTheLogoutButton(t *testing.T) {
	page := twoUserPortal(t, true)
	for _, width := range []int{375, 1280} {
		must(t, page.SetViewportSize(width, 800))
		overflow, err := page.Evaluate("() => document.documentElement.scrollWidth - document.documentElement.clientWidth")
		must(t, err)
		if overflow != 0 {
			t.Errorf("%dpx: the page is %v px wider than the window", width, overflow)
		}
		logout := page.GetByRole("button", playwright.PageGetByRoleOptions{Name: logoutButton})
		must(t, logout.Focus())
		must(t, expect.Locator(logout).ToBeInViewport(playwright.LocatorAssertionsToBeInViewportOptions{
			Ratio: playwright.Float(1)}))
	}
}

// nextRoute waits a short time for a request of the page.
func nextRoute(t *testing.T, routes <-chan playwright.Route, missing string) playwright.Route {
	t.Helper()
	select {
	case r := <-routes:
		return r
	case <-time.After(5 * time.Second):
		t.Fatal(missing)
	}
	return nil
}

// TestUIReturnDuringACheckIsNotLost hides and shows the page while a check
// waits for its answer. The clock never reaches the next regular check.
func TestUIReturnDuringACheckIsNotLost(t *testing.T) {
	const unchanged = "unchanged"
	for _, login := range []string{unchanged, bobName, ""} {
		t.Run("login "+login, func(t *testing.T) {
			page := twoUserPortal(t, false)
			draft := page.Locator("#label")
			must(t, draft.Fill("draft"))
			outdated := emptyList(t, page)
			must(t, page.Clock().PauseAt(time.Now().Add(time.Hour)))
			polls := make(chan playwright.Route, 8)
			must(t, page.Route(pendingPoll, func(r playwright.Route) { polls <- r }))
			setHidden(t, page, false) // starts a check
			first := nextRoute(t, polls, "the return to the page starts no check")
			setHidden(t, page, true)
			if login != unchanged {
				switchLogin(t, page, login)
			}
			setHidden(t, page, false)
			if len(polls) != 0 {
				t.Fatal("a second check runs beside the first one")
			}
			must(t, fulfill(first, 200, outdated))
			must(t, nextRoute(t, polls, "the return during a check is lost").Continue())
			switch login {
			case unchanged:
				must(t, expect.Locator(draft).ToHaveValue("draft"))
				must(t, expect.Locator(draft).ToBeFocused())
				must(t, expect.Locator(page.GetByTestId("new-key")).ToBeVisible())
			case bobName:
				wantOnlyBob(t, page)
			default:
				must(t, expect.Locator(page.Locator("form[action='/login']")).ToBeVisible())
			}
			if len(polls) != 0 {
				t.Errorf("%d more checks", len(polls))
			}
		})
	}
}

// TestUIRefusedFormBelongsToItsLogin polls on the page that shows a refused
// form, which is the answer to a POST.
func TestUIRefusedFormBelongsToItsLogin(t *testing.T) {
	e, page, token, _ := twoUsers(t)
	must(t, page.Locator("#label").Fill("draft-of-alice"))
	ttl := page.Locator("#ttl")
	must(t, ttl.Fill("30s"))
	must(t, page.Keyboard().Press("Enter"))
	wantFieldError(t, page, "#ttl", ttlError)

	blockCall(t, e, token)
	onePoll(t, page)
	must(t, expect.Locator(page.Locator("[data-pending-id]")).ToHaveCount(1))
	wantFieldError(t, page, "#ttl", ttlError)
	must(t, expect.Locator(ttl).ToHaveValue("30s"))
	must(t, expect.Locator(page.Locator("#label")).ToHaveValue("draft-of-alice"))

	switchLogin(t, page, bobName)
	onePoll(t, page)
	wantOnlyBob(t, page)
	must(t, expect.Locator(page.Locator("#label")).ToHaveValue(""))
	must(t, expect.Locator(page.Locator("#form-error")).ToHaveCount(0))
}
