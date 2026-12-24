//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

const toolsRoute = "**/portal/upstream/tools?name="

func toolsBody(t *testing.T, names ...string) string {
	t.Helper()
	tools := make([]map[string]string, 0, len(names))
	for _, n := range names {
		tools = append(tools, map[string]string{"name": n, "description": "about " + n})
	}
	b, err := json.Marshal(map[string]any{"tools": tools})
	must(t, err)
	return string(b)
}

// holdTools keeps the response for one server until the test delivers it.
func holdTools(t *testing.T, page playwright.Page, server string) chan playwright.Route {
	t.Helper()
	held := make(chan playwright.Route, 4)
	must(t, page.Route(toolsRoute+server, func(r playwright.Route) { held <- r }))
	return held
}

func fulfill(r playwright.Route, status int, body string) error {
	return r.Fulfill(playwright.RouteFulfillOptions{Status: playwright.Int(status),
		ContentType: playwright.String("application/json"), Body: body})
}

func TestUILateToolResponsesAreIgnored(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	slow, fast := holdTools(t, page, "private"), holdTools(t, page, "echo")
	dialog := page.Locator("#tools-dialog")
	heading, status := dialog.Locator("h2"), dialog.Locator("[data-tools-status]")
	rows := dialog.Locator("[data-tools-list] li")
	openSlow := page.Locator("[data-tools=private]")

	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"late success": {200, toolsBody(t, "late")},
		"late failure": {502, `{"error":"Could not reach private."}`},
	} {
		must(t, openSlow.Click())
		late := <-slow
		must(t, page.Keyboard().Press("Escape"))
		must(t, expect.Locator(dialog).ToBeHidden())
		must(t, page.Locator("[data-tools=echo]").Click())
		must(t, fulfill(<-fast, 200, toolsBody(t, "current")))
		must(t, expect.Locator(rows).ToHaveCount(1))
		_ = fulfill(late, tc.status, tc.body) // an aborted request may refuse it
		_, err := page.Evaluate("() => new Promise((done) => setTimeout(done, 200))")
		must(t, err)
		must(t, expect.Locator(heading).ToHaveText("Tools of echo"))
		must(t, expect.Locator(status).ToHaveText("1 tool"))
		must(t, expect.Locator(rows).ToHaveText([]string{"currentabout current"}))
		if t.Failed() {
			t.Fatal(name)
		}
		must(t, page.Keyboard().Press("Escape"))
	}

	must(t, openSlow.Click())
	late := <-slow
	must(t, page.Keyboard().Press("Escape"))
	_ = fulfill(late, 200, toolsBody(t, "late"))
	must(t, expect.Locator(dialog).ToBeHidden())
	must(t, expect.Locator(rows).ToHaveCount(0))
	must(t, expect.Locator(openSlow).ToBeFocused())
}

func TestUIToolsDialogCountsAndFilters(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	held := holdTools(t, page, "echo")
	dialog := page.Locator("#tools-dialog")
	status := dialog.Locator("[data-tools-status]")
	rows := dialog.Locator("[data-tools-list] li")
	filter := dialog.GetByLabel("Filter tools")
	show := func(names ...string) {
		t.Helper()
		must(t, page.Locator("[data-tools=echo]").Click())
		must(t, fulfill(<-held, 200, toolsBody(t, names...)))
		must(t, expect.Locator(rows).ToHaveCount(len(names)))
	}

	show()
	must(t, expect.Locator(status).ToHaveText("0 tools"))
	must(t, expect.Locator(filter).ToBeHidden())
	must(t, page.Keyboard().Press("Escape"))

	names := make([]string, 0, 115)
	for i := range 115 {
		names = append(names, fmt.Sprintf("tool_%03d", i))
	}
	show(names...)
	must(t, expect.Locator(status).ToHaveText("115 tools"))
	must(t, filter.Focus())
	must(t, page.Keyboard().Type("TOOL_11"))
	must(t, expect.Locator(rows).ToHaveCount(5))
	must(t, expect.Locator(status).ToHaveText("5 of 115 tools"))
	must(t, expect.Locator(filter).ToBeFocused())
	must(t, filter.Fill("no such tool"))
	must(t, expect.Locator(status).ToHaveText("0 of 115 tools"))
	must(t, filter.Fill(""))
	must(t, expect.Locator(rows).ToHaveCount(115))
	must(t, dialog.Locator("form[method=dialog] button").Click())

	show("only")
	must(t, expect.Locator(status).ToHaveText("1 tool"))
	must(t, expect.Locator(filter).ToBeHidden())
}
