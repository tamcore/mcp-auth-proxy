//go:build e2e

package e2e

import (
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

func TestUIEditURLPreserveCredentials(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "bob")
	const token = "test-upstream-token"
	must(t, page.Locator("#up-bearer").Fill(token))
	uiAddServer(t, page, forgeServer, httpMCPUpstream(t))

	handler := httputil.NewSingleHostReverseProxy(mustURL(t, httpMCPUpstream(t)))
	dst := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		handler.ServeHTTP(w, r)
	}))
	t.Cleanup(dst.Close)
	row := page.GetByTestId("server").Filter(playwright.LocatorFilterOptions{Has: page.Locator("[data-tools=github]")})
	must(t, row.GetByText("Edit URL").Click())
	keep := row.GetByLabel("Preserve credentials")
	bearer := row.Locator("input[name=bearer]")
	must(t, expect.Locator(keep).Not().ToBeChecked())
	must(t, expect.Locator(bearer).ToHaveValue(""))
	must(t, row.Locator("input[name=url]").Fill(dst.URL))
	must(t, row.GetByText("Save URL").Click())
	must(t, expect.Locator(row.Locator("#form-error")).ToContainText("HTTP 401"))
	must(t, keep.Check())
	must(t, bearer.Fill("replacement"))
	must(t, row.GetByText("Save URL").Click())
	must(t, expect.Locator(bearer).ToBeFocused())
	must(t, expect.Locator(bearer).ToHaveValue(""))
	must(t, expect.Locator(keep).Not().ToBeChecked())
	current := row.GetByLabel("Current portal password")
	must(t, keep.Check())
	must(t, current.Fill("wrong-password"))
	must(t, row.GetByText("Save URL").Click())
	must(t, expect.Locator(current).ToBeFocused())
	must(t, expect.Locator(current).ToHaveValue(""))
	must(t, expect.Locator(keep).Not().ToBeChecked())
	must(t, keep.Check())
	must(t, current.Fill(bobPassword))
	must(t, row.GetByText("Save URL").Click())
	must(t, expect.Locator(row.Locator("code")).ToHaveText(dst.URL))
}
