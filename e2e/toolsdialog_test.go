//go:build e2e

package e2e

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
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

// closeThenAnswer closes the dialog and answers its request in one task, so
// the answer is processed before the queued close event. It returns what the
// dialog holds when the page code is done with the answer.
const closeThenAnswer = `async ({ ok, body }) => {
  const dialog = document.getElementById("tools-dialog");
  const real = window.fetch;
  let answer;
  window.fetch = () => new Promise((resolve) => (answer = resolve));
  document.querySelector("[data-tools=echo]").click();
  window.fetch = real;
  let closed = false;
  dialog.addEventListener("close", () => (closed = true), { once: true });
  let read;
  const wasRead = new Promise((resolve) => (read = resolve));
  dialog.close();
  answer({ ok, json: async () => (read(), body) });
  await wasRead;
  for (let i = 0; i < 20; i++) await Promise.resolve();
  return JSON.stringify({
    closeEventRan: closed,
    rows: dialog.querySelectorAll("[data-tools-list] li").length,
    status: dialog.querySelector("[data-tools-status]").textContent,
  });
}`

func TestUIAnswerBetweenCloseAndItsEventIsIgnored(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	for name, answer := range map[string]map[string]any{
		"success": {"ok": true, "body": map[string]any{"tools": []any{map[string]any{"name": "late", "description": ""}}}},
		"failure": {"ok": false, "body": map[string]any{"error": "late error"}},
	} {
		got, err := page.Evaluate(closeThenAnswer, answer)
		must(t, err)
		if want := `{"closeEventRan":false,"rows":0,"status":"Loading…"}`; got != want {
			t.Errorf("%s: dialog holds %v, want %s", name, got, want)
		}
	}
}

func TestUIToolsDialogFitsAndKeepsFocus(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	held := holdTools(t, page, "echo")
	names := make([]string, 0, 115)
	for i := range 115 {
		names = append(names, fmt.Sprintf("a_rather_long_tool_name_for_a_narrow_screen_%03d", i))
	}
	opener, dialog := page.Locator("[data-tools=echo]"), page.Locator("#tools-dialog")
	for _, width := range []int{375, 1280} {
		must(t, page.SetViewportSize(width, 800))
		must(t, opener.Focus())
		must(t, page.Keyboard().Press("Enter"))
		must(t, fulfill(<-held, 200, toolsBody(t, names...)))
		must(t, expect.Locator(dialog.Locator("[data-tools-list] li")).ToHaveCount(115))
		fits, err := dialog.Evaluate(`(d) => {
  const box = d.getBoundingClientRect();
  return box.left >= 0 && box.right <= innerWidth && box.top >= 0 && box.bottom <= innerHeight &&
    [d, ...d.querySelectorAll("li, input, [data-tools-list]")].every((el) => el.scrollWidth <= el.clientWidth);
}`, nil)
		must(t, err)
		if fits != true {
			t.Errorf("the dialog does not fit at %dpx", width)
		}
		must(t, expect.Locator(dialog.Locator("form[method=dialog] button")).ToBeFocused())
		must(t, page.Keyboard().Press("Tab"))
		must(t, expect.Locator(dialog.GetByLabel("Filter tools")).ToBeFocused())
		must(t, page.Keyboard().Type("_114"))
		must(t, expect.Locator(dialog.Locator("[data-tools-list] li")).ToHaveCount(1))
		must(t, page.Keyboard().Press("Escape")) // a search field may take the first one to clear itself
		if open, err := dialog.IsVisible(); err == nil && open {
			must(t, page.Keyboard().Press("Escape"))
		}
		must(t, expect.Locator(dialog).ToBeHidden())
		must(t, expect.Locator(opener).ToBeFocused())
	}
}

func TestUIToolsDialogShowsMetadataOnDemand(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	readOnly := &mcp.ToolAnnotations{ReadOnlyHint: true}
	srv := mcp.NewServer(&mcp.Implementation{Name: "metadata", Version: "test"}, nil)
	for _, tool := range []*mcp.Tool{
		{Name: "hourly", Title: "Hourly <b>forecast</b>", Annotations: readOnly, InputSchema: json.RawMessage(
			`{"type":"object","properties":{"station":{"type":"integer"}}}`)},
		{Name: "plain", InputSchema: json.RawMessage(`{"type":"object"}`)},
	} {
		srv.AddTool(tool, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return &mcp.CallToolResult{}, nil
		})
	}
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)
	must(t, page.Locator("#up-name").Fill("weather"))
	must(t, page.Locator("#up-url").Fill(ts.URL))
	must(t, page.Locator("form[action='/portal/upstream'] button").Click())
	must(t, page.Locator("[data-tools=weather]").Click())

	rows := page.Locator("[data-tools-list] li")
	must(t, expect.Locator(rows.First()).ToContainText("Hourly <b>forecast</b>")) // text, not markup
	must(t, expect.Locator(rows.First()).ToContainText("The server says: read-only"))
	schema := rows.First().Locator("pre")
	must(t, expect.Locator(schema).ToBeHidden())
	must(t, rows.First().Locator("summary").Click())
	must(t, expect.Locator(schema).ToContainText("station"))
	must(t, expect.Locator(rows.Last().Locator("details, strong")).ToHaveCount(0))
	must(t, expect.Locator(rows.Last()).Not().ToContainText("The server says"))
}

func TestUIToolsDialogShowsComposedInput(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	held := holdTools(t, page, "echo")
	long := strings.Repeat("a_very_long_value_", 20)
	inputs := []struct {
		schema string
		want   string // text of the opened input, empty for no control
	}{
		{`{"type":"object","oneOf":[{"required":["station"]},{"required":["city"]}]}`, "city"},
		{`{"$ref":"#/$defs/place","$defs":{"place":{"type":"object","title":"<i>place</i>"}}}`, "<i>place</i>"},
		{`{"type":"object","properties":{"q":{"const":"` + long + `"}}}`, long},
		{`{"type":"object","additionalProperties":{"type":"integer"}}`, "integer"},
		{`{"type":"object"}`, ""},
		{`{"$schema":"x","type":"object","properties":{},"required":[],"additionalProperties":false}`, ""},
	}
	tools := make([]string, 0, len(inputs))
	for i, in := range inputs {
		tools = append(tools, fmt.Sprintf(`{"name":"tool_%d","description":"","input":%s}`, i, in.schema))
	}
	rows := page.Locator("[data-tools-list] li")
	for _, width := range []int{375, 1280} {
		must(t, page.SetViewportSize(width, 800))
		must(t, page.Locator("[data-tools=echo]").Click())
		must(t, fulfill(<-held, 200, `{"tools":[`+strings.Join(tools, ",")+`]}`))
		must(t, expect.Locator(rows).ToHaveCount(len(inputs)))
		for i, in := range inputs {
			row := rows.Nth(i)
			if in.want == "" {
				must(t, expect.Locator(row.Locator("details")).ToHaveCount(0))
				continue
			}
			must(t, row.Locator("summary").Focus())
			must(t, page.Keyboard().Press("Enter"))
			must(t, expect.Locator(row.Locator("pre")).ToBeVisible())
			must(t, expect.Locator(row.Locator("pre")).ToContainText(in.want))
			must(t, expect.Locator(row.Locator("i")).ToHaveCount(0))
		}
		fits, err := page.Locator("#tools-dialog").Evaluate(`(d) => d.getBoundingClientRect().right <= innerWidth &&
  [d, ...d.querySelectorAll("li, pre, [data-tools-list]")].every((el) => el.scrollWidth <= el.clientWidth)`, nil)
		must(t, err)
		if fits != true {
			t.Errorf("the opened schemas do not fit at %dpx", width)
		}
		must(t, page.Keyboard().Press("Escape"))
	}
}
