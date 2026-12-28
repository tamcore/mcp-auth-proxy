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

const desktopLabel = "Desktop"

func seedAuditFilters(t *testing.T, e *env) {
	t.Helper()
	st := openStore(t, e)
	alice, err := st.UserByName(t.Context(), "alice")
	must(t, err)
	labels := []string{desktopLabel, "Laptop"}
	seedKeys(t, st, 0, 2, func(i int) string { return labels[i] })
	now := time.Now().UTC()
	add := func(id string, key int, tool, result, text string, response *string) {
		t.Helper()
		must(t, st.AppendAudit(t.Context(), &store.AuditEntry{ID: id, UserID: alice.ID,
			KeyID: fmt.Sprintf("k_seed_%d", key), KeyLabel: labels[key],
			ToolName: tool, Outcome: result, Arguments: text, Response: response, CreatedAt: now}))
	}
	reply := "Needle & thread"
	for i := range 101 {
		add(fmt.Sprintf("a_%03d", i), 0, "git__list_issues", store.AuditSuccess, fmt.Sprintf("call-%03d", i), &reply)
		add(fmt.Sprintf("z_%03d", i), 1, "other__get_file", store.AuditFailed, "unrelated", nil)
	}
	add("b", 1, "git__list_issues", store.AuditSuccess, reply, nil)
	add("c", 0, "git__list_issues", store.AuditToolError, reply, nil)
	add("d", 0, "git__get_file", store.AuditSuccess, reply, nil)
	add("e", 0, "other__list_issues", store.AuditSuccess, reply, nil)
	add("f", 0, "git__list_issues", store.AuditSuccess, "unrelated", nil)
	add("g", 0, "git__list_*", store.AuditFailed, "literal star", nil)
}

func TestUIAuditFiltersAcrossPages(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{JavaScriptEnabled: playwright.Bool(false)})
	uiAcceptInvite(t, page, logs, "alice")
	seedAuditFilters(t, e)
	rows := page.GetByTestId("audit-row")
	for _, width := range []int{375, 1280} {
		must(t, page.SetViewportSize(width, 800))
		gotoPath(t, page, auditPath)
		tool := page.Locator("#audit-tool")
		must(t, expect.Locator(tool).ToHaveAttribute("list", "audit-tools"))
		must(t, expect.Locator(page.Locator(`#audit-tools option[value="git__list_issues"]`)).ToHaveCount(1))
		must(t, expect.Locator(page.Locator(`#audit-tools option[value="=git__list_*"]`)).ToHaveCount(1))
		for name, label := range map[string]string{"Key": desktopLabel, "Server": "git", "Result": "Success"} {
			_, err := page.GetByLabel(name, playwright.PageGetByLabelOptions{Exact: playwright.Bool(true)}).
				SelectOption(playwright.SelectOptionValues{Labels: &[]string{label}})
			must(t, err)
		}
		search := page.GetByLabel("Arguments or response")
		must(t, tool.Fill("list_*"))
		must(t, search.Fill("needle & thread"))
		must(t, clickButton(page, "Apply filters"))
		must(t, expect.Locator(rows).ToHaveCount(100))
		must(t, expect.Locator(rows.First()).ToContainText("call-100"))
		must(t, clickButton(page, "Older calls"))
		must(t, expect.Locator(rows).ToHaveCount(1))
		must(t, expect.Locator(rows).ToContainText("call-000"))
		must(t, expect.Locator(search).ToHaveValue("needle & thread"))
		if strings.Contains(page.URL(), "needle") {
			t.Fatal("search text in URL")
		}
		must(t, clickButton(page, "Newest calls"))
		must(t, expect.Locator(rows).ToHaveCount(100))
		must(t, tool.Fill("git__get_file"))
		must(t, clickButton(page, "Apply filters"))
		must(t, expect.Locator(rows).ToHaveCount(1))
		must(t, expect.Locator(rows).ToContainText("git__get_file"))
		must(t, search.Fill("absent"))
		must(t, clickButton(page, "Apply filters"))
		must(t, expect.Locator(page.GetByText("No calls match these filters.")).ToBeVisible())
		wantAllInSight(t, page, "filtered audit log")
		must(t, page.GetByText("Clear filters").Click())
		must(t, expect.Locator(rows.First()).ToContainText("other__get_file"))
		must(t, expect.Locator(search).ToHaveValue(""))
	}
}
