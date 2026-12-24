//go:build e2e

package e2e

import (
	"errors"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/mxschmitt/playwright-go"
)

const farZone = "Pacific/Kiritimati" // UTC+14

// setNtfyTarget saves the fake ntfy server and returns to the portal.
func setNtfyTarget(t *testing.T, e *env, page playwright.Page) {
	t.Helper()
	gotoPath(t, page, "/settings#notify")
	must(t, page.Locator("#ntfy-url").Fill(e.ntfy.srv.URL))
	must(t, page.Locator("#ntfy-topic").Fill("times"))
	must(t, page.GetByRole("button", playwright.PageGetByRoleOptions{Name: savePushButton}).Click())
	must(t, expect.Locator(page.GetByText("Codes for your keys go to")).ToBeVisible())
	gotoPath(t, page, "/")
}

// messageExpiry reads the end of the code from a notification. Its error never
// has the message, because that has the code.
func messageExpiry(message string) (time.Time, error) {
	expiry := regexp.MustCompile(`\(expires 3 min after it was sent, at ([-0-9]{10} [:0-9]{8}) UTC\)`)
	m := expiry.FindStringSubmatch(message)
	if m == nil {
		return time.Time{}, errors.New("the notification does not name its lifetime and end with date and zone")
	}
	end, err := time.Parse(time.DateTime, m[1])
	if err != nil {
		return time.Time{}, errors.New("the notification names an invalid end")
	}
	return end, nil
}

func TestExpiryErrorsNeverShowTheMessage(t *testing.T) {
	const code = "SENTINEL"
	for _, message := range []string{"One-time code: " + code, "One-time code: " + code + " (expires 12:14:54).",
		"One-time code: " + code + " (expires 3 min after it was sent, at 2026-99-99 00:00:00 UTC)."} {
		if _, err := messageExpiry(message); err == nil || strings.Contains(err.Error(), code) {
			t.Error("the error is missing or shows the code")
		}
	}
}

// TestUINotificationAndPortalAgree compares one request in the notification
// and in a browser that is 14 hours ahead of UTC.
func TestUINotificationAndPortalAgree(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{TimezoneId: playwright.String(farZone),
		Locale: playwright.String("en-GB"), Viewport: &playwright.Size{Width: 375, Height: 812}})
	uiAcceptInvite(t, page, logs, "alice")
	must(t, page.GetByRole("link", playwright.PageGetByRoleOptions{Name: settingsLink}).Click())
	must(t, expect.Page(page).ToHaveURL(regexp.MustCompile("/settings#notify$")))
	must(t, expect.Locator(page.Locator("#notify")).ToBeInViewport())
	setNtfyTarget(t, e, page)
	blockCall(t, e, uiNewToken(t, page, "notebook"))
	e.ntfy.waitFor(t, 1)
	msg, _ := e.ntfy.last()["message"].(string)
	end, err := messageExpiry(msg)
	must(t, err)

	gotoPath(t, page, "/settings")
	must(t, page.GetByRole("link", playwright.PageGetByRoleOptions{Name: "Open requests in the portal"}).Click())
	must(t, expect.Page(page).ToHaveURL(regexp.MustCompile("/#pending$")))
	must(t, expect.Locator(page.Locator("#pending")).ToBeInViewport())
	must(t, expect.Locator(page.GetByTestId("pending-delivery")).ToHaveText("Notification handed over to ntfy."))
	wantFarTime(t, page.GetByTestId("pending-expiry").Locator("time"), end)

	// The same rendering for a fixed instant on another date than UTC.
	fixed := time.Date(2025, 12, 31, 23, 58, 0, 0, time.UTC)
	_, err = page.Evaluate(`([iso, text]) => {
  const time = document.querySelector("[data-testid=pending-expiry] time").cloneNode();
  time.id = "fixed";
  time.dateTime = iso;
  time.textContent = text;
  time.removeAttribute("title");
  document.querySelector("main").append(time);
  window.proxyUI.localTimes();
}`, []string{fixed.Format(time.RFC3339), fixed.Format("2006-01-02 15:04 UTC")})
	must(t, err)
	wantFarTime(t, page.Locator("#fixed"), fixed)
	must(t, expect.Locator(page.Locator("#fixed")).ToContainText("1 Jan 2026"))
}

func wantFarTime(t *testing.T, shown playwright.Locator, end time.Time) {
	t.Helper()
	zone, err := time.LoadLocation(farZone)
	must(t, err)
	must(t, expect.Locator(shown).ToHaveAttribute("datetime", end.Format(time.RFC3339)))
	must(t, expect.Locator(shown).ToHaveAttribute("title", end.Format("2006-01-02 15:04 UTC")))
	must(t, expect.Locator(shown).ToContainText(end.In(zone).Format("2 Jan 2006")))
	must(t, expect.Locator(shown).ToContainText(end.In(zone).Format("15:04")))
}

// TestUIDeliveryResultReachesTheOpenPage holds the notification while the
// portal already shows the request.
func TestUIDeliveryResultReachesTheOpenPage(t *testing.T) {
	for status, want := range map[int]string{
		http.StatusOK:                  "Notification handed over to ntfy.",
		http.StatusInternalServerError: "The notification failed (ntfy), so the code is only here.",
	} {
		e, logs := startMultiUserEnv(t)
		page := newPage(t, e, playwright.BrowserNewContextOptions{})
		uiAcceptInvite(t, page, logs, "alice")
		setNtfyTarget(t, e, page)
		token := uiNewToken(t, page, "notebook")
		must(t, page.Clock().Install())
		gotoPath(t, page, "/")
		answer := e.ntfy.hold()
		sess := e.mcpClient(t, token)
		answered := make(chan error, 1)
		go func() {
			_, err := sess.CallTool(t.Context(), &mcp.CallToolParams{Name: echoTool, Arguments: map[string]any{textArg: "hi"}})
			answered <- err
		}()
		e.ntfy.waitFor(t, 1)
		onePoll(t, page)
		card, delivery := page.Locator("[data-pending-id]"), page.GetByTestId("pending-delivery")
		news, deny := page.Locator("[data-pending-news]"), card.Locator("form[action*='/deny/'] button")
		must(t, expect.Locator(delivery).ToHaveText("The notification is not confirmed yet."))
		must(t, expect.Locator(news).ToHaveText("1 new authorization request. 1 open."))
		id := attr(t, page, "[data-pending-id]", "data-pending-id")
		must(t, deny.Focus())
		_, err := page.Evaluate("() => (document.querySelector('[data-pending-news]').textContent = 'unchanged')")
		must(t, err)

		answer <- status
		select {
		case err := <-answered:
			must(t, err)
		case <-time.After(15 * time.Second):
			t.Fatal("the call does not end after its notification")
		}
		onePoll(t, page)
		must(t, expect.Locator(delivery).ToHaveText(want))
		must(t, expect.Locator(card).ToHaveAttribute("data-pending-id", id))
		must(t, expect.Locator(deny).ToBeFocused())
		must(t, expect.Locator(news).ToHaveText("unchanged"))
		if n := e.ntfy.count(); n != 1 {
			t.Errorf("%d notifications, want 1", n)
		}
	}
}
