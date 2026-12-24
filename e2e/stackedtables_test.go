//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const longUser = "a_user_name_with_the_most_characters_that_the_proxy_allows_64_xx"

// seedActivity adds a user with the longest name, and calls of alice and of
// that user with long values and each outcome. It returns the values.
func seedActivity(t *testing.T, st *store.Store) []string {
	t.Helper()
	now := time.Now().UTC()
	must(t, st.CreateUser(t.Context(), &store.User{ID: "u_long", Username: longUser, PasswordHash: "x", CreatedAt: now}))
	alice, err := st.UserByName(t.Context(), "alice")
	must(t, err)
	seedKeys(t, st, "alice", 0, 6, func(i int) string { return fmt.Sprintf("Claude on laptop %d", i) })
	values := []string{longName("label_"), longName("echo__tool_"), longName(`{"text":"argument_`), longName("response_")}
	outcomes := []string{store.AuditSuccess, store.AuditToolError, store.AuditFailed, ""}
	for i := range 2 * len(outcomes) {
		owner := []string{alice.ID, "u_long"}[i%2]
		must(t, st.AppendAudit(t.Context(), &store.AuditEntry{ID: fmt.Sprintf("a_%d", i), UserID: owner,
			KeyID: "k_seed_0", KeyLabel: values[0], ToolName: values[1], Arguments: values[2], Response: &values[3],
			Outcome: outcomes[i/2], CreatedAt: now.Add(time.Duration(-i) * time.Minute)}))
	}
	return values
}

// cellLabels returns the labels that the cells of a row show.
const cellLabels = `(row) => [...row.cells].map((cell) => getComputedStyle(cell, "::before").content)
  .filter((c) => c !== "none").join(" ")`

func exact(in playwright.Locator, text string) playwright.Locator {
	return in.GetByText(text, playwright.LocatorGetByTextOptions{Exact: playwright.Bool(true)})
}

func TestUIAdminAndAuditShowEverythingOnNarrowScreens(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	values := seedActivity(t, openStore(t, e))
	row := page.GetByTestId("user-row").Filter(playwright.LocatorFilterOptions{HasText: longUser})
	call := page.GetByTestId("audit-row").First()
	for _, width := range []int{320, 375, 768, 1024, 1440} {
		must(t, page.SetViewportSize(width, 800))
		wantLabels := func(row playwright.Locator, want string) {
			t.Helper()
			got, err := row.Evaluate(cellLabels, nil)
			must(t, err)
			if labelled, narrow := strings.Contains(fmt.Sprint(got), want), width < 1024; labelled != narrow {
				t.Errorf("%dpx: the labels of a row are %v", width, got)
			}
		}

		gotoPath(t, page, auditPath)
		wantAllInSight(t, page, fmt.Sprintf("audit at %dpx", width))
		for _, value := range values {
			must(t, expect.Locator(exact(call, value)).ToBeVisible())
		}
		wantLabels(call, `"Arguments"`)

		gotoPath(t, page, "/admin")
		wantAllInSight(t, page, fmt.Sprintf("admin at %dpx", width))
		must(t, expect.Locator(exact(row, longUser)).ToBeVisible())
		must(t, expect.Locator(button(row, "Disable")).ToBeVisible())
		must(t, expect.Locator(button(row, "New password reset link")).ToBeVisible())
		wantLabels(row, `"State"`)
		wantLabels(page.GetByTestId("activity-"+longUser), `"Keys active / revoked"`)
	}

	must(t, page.SetViewportSize(320, 800))
	confirmAction(t, row, "Disable")
	must(t, expect.Locator(button(row, "Enable")).ToBeVisible())
	must(t, button(row, "New password reset link").Click())
	must(t, expect.Locator(page.GetByTestId("new-invite")).ToContainText(longUser))
	wantAllInSight(t, page, "a reset link at 320px")
}

func TestUIStackedLabelsAreReadableInEachTheme(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	seedActivity(t, openStore(t, e))
	for name, theme := range map[string]struct {
		system *playwright.ColorScheme
		chosen string
	}{
		"light":       {playwright.ColorSchemeDark, "light"},
		"dark":        {playwright.ColorSchemeLight, "dark"},
		"system dark": {playwright.ColorSchemeDark, "auto"},
	} {
		must(t, page.EmulateMedia(playwright.PageEmulateMediaOptions{ColorScheme: theme.system}))
		must(t, page.Locator(fmt.Sprintf("[data-theme-set=%q]", theme.chosen)).Click())
		for _, width := range []int{320, 375} {
			must(t, page.SetViewportSize(width, 800))
			for path, row := range map[string]string{auditPath: "audit-row", "/admin": "user-row"} {
				gotoPath(t, page, path)
				label := page.GetByTestId(row).First().Locator("td[data-label]").First()
				wantContrastOf(t, fmt.Sprintf("%s at %dpx, %s", path, width, name), label, "::before")
			}
		}
	}
}
