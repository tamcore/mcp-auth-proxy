//go:build e2e

package e2e

import (
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/mxschmitt/playwright-go"
)

const (
	allSessions  = "All servers"
	shortTTL     = 30 * time.Minute
	customButton = "Authorize for this time"
	insteadLabel = "End the session for all servers"
)

// aheadPortal has a key with a TTL of 30 minutes and the servers echo, private
// and github, in a browser with or without JavaScript.
func aheadPortal(t *testing.T, script bool) (key playwright.Locator, sess *mcp.ClientSession) {
	t.Helper()
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{JavaScriptEnabled: playwright.Bool(script),
		TimezoneId: playwright.String(browserZone)})
	uiAcceptInvite(t, page, logs, "alice")
	uiAddServer(t, page, forgeServer, forgeUpstream(t))
	sess = e.mcpClient(t, uiCreateKeyWithTTL(t, page, "notebook", "30m"))
	gotoPath(t, page, "/")
	return page.GetByTestId("key"), sess
}

func bothScripts(t *testing.T, run func(t *testing.T, script bool)) {
	t.Helper()
	for name, script := range map[string]bool{"with script": true, "without script": false} {
		t.Run(name, func(t *testing.T) { run(t, script) })
	}
}

// customForm opens the form for a custom time of a key with open controls.
func customForm(t *testing.T, key playwright.Locator) playwright.Locator {
	t.Helper()
	section := key.GetByTestId("one-off")
	must(t, section.Locator("summary").Click())
	return section
}

func choose(t *testing.T, form playwright.Locator, label string) {
	t.Helper()
	_, err := form.GetByLabel("Authorize for", playwright.LocatorGetByLabelOptions{Exact: playwright.Bool(true)}).
		SelectOption(playwright.SelectOptionValues{Labels: &[]string{label}})
	must(t, err)
}

// sessionEnd returns the end of the session of the key with this name.
func sessionEnd(t *testing.T, key playwright.Locator, name string) time.Time {
	t.Helper()
	row := key.GetByTestId("key-sessions").Locator("li").Filter(playwright.LocatorFilterOptions{HasText: name})
	text, err := row.Locator("time").GetAttribute("datetime")
	must(t, err)
	end, err := time.Parse(time.RFC3339, text)
	must(t, err)
	return end
}

func wantEndIn(t *testing.T, what string, end time.Time, want time.Duration) {
	t.Helper()
	if left := time.Until(end); left > want || left < want-2*time.Minute {
		t.Errorf("%s: the session lasts %v, want %v", what, left, want)
	}
}

func TestUIAuthorizeRefusesConflictingChoices(t *testing.T) {
	bothScripts(t, func(t *testing.T, script bool) {
		key, _ := aheadPortal(t, script)
		for _, label := range []string{echoOnly, allServers} {
			openManage(t, key)
			authorizeNow(t, key, label)
		}
		openManage(t, key)
		all, echo := sessionEnd(t, key, allSessions), sessionEnd(t, key, echoOnly)
		form := key.GetByTestId("authorize")
		must(t, expect.Locator(form.GetByTestId("conflict-hint")).ToBeHidden())
		must(t, form.GetByLabel(insteadLabel).Check())
		choose(t, form, allServers)
		must(t, expect.Locator(form.GetByTestId("conflict-hint")).ToBeVisible())
		time.Sleep(1100 * time.Millisecond) // a renewal would show in the seconds
		must(t, button(form, authorizeButton).Click())
		must(t, expect.Locator(form.Locator("#form-error")).ToContainText("exclude each other"))
		must(t, expect.Locator(form.GetByLabel(insteadLabel)).ToBeChecked())
		if got := sessionEnd(t, key, allSessions); !got.Equal(all) {
			t.Errorf("the session for all servers ends %v, before %v", got, all)
		}
		if got := sessionEnd(t, key, echoOnly); !got.Equal(echo) {
			t.Errorf("the session for echo ends %v, before %v", got, echo)
		}
	})
}

// Only the wrong field is corrected. The choice to end the broad session holds.
func TestUIAuthorizeRetryKeepsTheReplacement(t *testing.T) {
	bothScripts(t, func(t *testing.T, script bool) {
		key, sess := aheadPortal(t, script)
		for _, label := range []string{forgeServer + " only", allServers} {
			openManage(t, key)
			authorizeNow(t, key, label)
		}
		openManage(t, key)
		independent := sessionEnd(t, key, forgeServer+" only")
		form := customForm(t, key)
		choose(t, form, echoOnly)
		must(t, form.GetByLabel(insteadLabel).Check())
		must(t, form.Locator("input[name=for]").Fill("30s"))
		must(t, button(form, customButton).Click())
		must(t, expect.Locator(form.Locator("#form-error")).ToBeVisible())
		must(t, expect.Locator(form.GetByLabel(insteadLabel)).ToBeChecked())
		must(t, expect.Locator(key.GetByTestId("authorize").GetByLabel(insteadLabel)).Not().ToBeChecked())
		must(t, form.Locator("input[name=for]").Fill("2h"))
		must(t, button(form, customButton).Click())
		must(t, expect.Locator(key.GetByTestId("key-activity")).ToContainText("echo authorized until"))

		openManage(t, key)
		must(t, expect.Locator(key.GetByTestId("key-sessions").Locator("li")).ToHaveCount(2))
		wantEndIn(t, "echo", sessionEnd(t, key, echoOnly), 2*time.Hour)
		if got := sessionEnd(t, key, forgeServer+" only"); !got.Equal(independent) {
			t.Errorf("the independent session ends %v, before %v", got, independent)
		}
		wantRuns(t, "after the retry", sess, true, false)
		if res := callTool(t, sess, forgeServer+"__"+searchTool, map[string]any{}); res.IsError {
			t.Errorf("the independent session is gone: %s", textOf(res))
		}
	})
}

func TestUIAuthorizeTimesAreSeparate(t *testing.T) {
	bothScripts(t, func(t *testing.T, script bool) {
		key, _ := aheadPortal(t, script)
		openManage(t, key)
		form := customForm(t, key)
		choose(t, form, allServers)
		must(t, form.Locator("input[name=for]").Fill("12h"))
		must(t, form.Locator("summary").Click()) // collapsed, but still filled in
		authorizeNow(t, key, allServers)
		openManage(t, key)
		wantEndIn(t, "the usual time", sessionEnd(t, key, allSessions), shortTTL)

		form = customForm(t, key)
		choose(t, form, allServers)
		must(t, form.Locator("input[name=for]").Fill("12h"))
		must(t, form.Locator("input[name=for]").Press("Enter")) // sends this form
		must(t, expect.Locator(form.Locator("input[name=for]")).ToBeHidden())
		openManage(t, key)
		wantEndIn(t, "a duration", sessionEnd(t, key, allSessions), 12*time.Hour)

		end := time.Now().UTC().Add(5 * time.Hour).Truncate(time.Minute)
		if script {
			zone, err := time.LoadLocation(browserZone)
			must(t, err)
			end = end.In(zone)
		}
		form = customForm(t, key)
		choose(t, form, allServers)
		must(t, form.Locator("input[name=until]").Fill(end.Format("2006-01-02T15:04")))
		must(t, button(form, customButton).Click())
		must(t, expect.Locator(form.Locator("input[name=until]")).ToBeHidden())
		openManage(t, key)
		if got := sessionEnd(t, key, allSessions); !got.Equal(end) {
			t.Errorf("an end time: the session ends %v, want %v", got, end)
		}
		must(t, expect.Locator(key.GetByTestId("key-activity")).ToContainText("session 30m"))
	})
}
