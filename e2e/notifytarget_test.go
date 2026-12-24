//go:build e2e

package e2e

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

// TestUIChangingThePushServer saves a target with a token, then moves to
// another server: the saved token is not reused, and an error keeps the input.
func TestUIChangingThePushServer(t *testing.T) {
	tokens := make(chan string, 8)
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/health" {
			_, _ = w.Write([]byte(`{"healthy":true}`))
			return
		}
		tokens <- r.Header.Get("Authorization")
	}))
	t.Cleanup(other.Close)

	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	gotoPath(t, page, "/settings")
	card := page.Locator("section[aria-labelledby=notify]")
	keep, none := card.GetByLabel("Keep the saved token"), card.GetByLabel("No token")
	replace, token := card.GetByLabel("Use this token:"), page.Locator("#ntfy-token")
	alert := page.GetByRole("alert").First()
	save := func() {
		t.Helper()
		must(t, page.GetByRole("button", playwright.PageGetByRoleOptions{Name: "Save and send test push"}).Click())
	}

	must(t, expect.Locator(keep).ToHaveCount(0))
	must(t, expect.Locator(none).ToBeChecked())
	must(t, page.Locator("#ntfy-url").Fill(e.ntfy.srv.URL))
	must(t, page.Locator("#ntfy-topic").Fill("first"))
	must(t, token.Fill("tk_synthetic_1"))
	must(t, expect.Locator(replace).ToBeChecked())
	save()
	must(t, expect.Locator(card).ToContainText("with a saved access token"))
	must(t, expect.Locator(keep).ToBeChecked())
	must(t, expect.Locator(token).ToHaveValue(""))

	must(t, page.Locator("#ntfy-url").Fill(other.URL))
	must(t, page.Locator("#ntfy-topic").Fill("second"))
	save()
	must(t, expect.Locator(alert).ToContainText("belongs to another server"))
	must(t, expect.Locator(page.Locator("#ntfy-url")).ToHaveValue(other.URL))
	must(t, expect.Locator(page.Locator("#ntfy-topic")).ToHaveValue("second"))
	must(t, expect.Locator(card).ToContainText(e.ntfy.srv.URL+"/first"))
	if len(tokens) != 0 {
		t.Fatal("the new server was contacted with the saved token selected")
	}

	must(t, none.Check())
	save()
	must(t, expect.Locator(card).ToContainText(other.URL+"/second"))
	must(t, expect.Locator(card).ToContainText("without an access token"))
	if got := <-tokens; got != "" {
		t.Fatal("the test push carried a token although none was chosen")
	}
}
