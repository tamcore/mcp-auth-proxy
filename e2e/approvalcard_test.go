//go:build e2e

package e2e

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/mxschmitt/playwright-go"
)

const (
	forecastTool = "get_hourly_forecast_for_location"
	longTool     = "get_hourly_forecast_for_location_with_wind_and_rain_probability"
)

// cardProblems returns what is unreadable in the pending cards: overlapping,
// clipped or off-screen parts.
const cardProblems = `() => {
  const problems = [];
  const width = document.documentElement.clientWidth;
  if (document.documentElement.scrollWidth > width) problems.push("page scrolls sideways");
  for (const card of document.querySelectorAll("[data-pending-id]")) {
    const parts = ["pending-key", "pending-key-ref", "pending-tool", "pending-expiry", "pending-code"]
      .map((id) => [id, card.querySelector("[data-testid=" + id + "]")]);
    for (const b of card.querySelectorAll("button, select")) parts.push([b.textContent, b]);
    const boxes = parts.map(([name, el]) => [name, el.getBoundingClientRect(), el]);
    boxes.forEach(([name, a, el], i) => {
      if (a.width === 0 || a.height === 0) problems.push(name + " is not visible");
      if (a.left < 0 || a.right > width) problems.push(name + " leaves the screen");
      if (getComputedStyle(el).display !== "inline" && el.scrollWidth > el.clientWidth + 1)
        problems.push(name + " is clipped");
      for (const [other, b] of boxes.slice(i + 1))
        if (a.left < b.right && a.right > b.left && a.top < b.bottom && a.bottom > b.top)
          problems.push(name + " overlaps " + other);
    });
  }
  return problems.join("; ");
}`

func TestUIApprovalCardIsReadable(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	must(t, page.Locator("#up-name").Fill("weather"))
	must(t, page.Locator("#up-url").Fill(weatherUpstream(t)))
	must(t, page.Locator("form[action='/portal/upstream'] button").Click())
	must(t, expect.Locator(page.Locator("[data-tools=weather]")).ToBeVisible())
	longLabel := strings.Repeat("notebook", 10)
	for label, tool := range map[string]string{"Notebook": forecastTool, longLabel: longTool} {
		gotoPath(t, page, "/")
		must(t, page.Locator("#label").Fill(label))
		must(t, page.Locator("#ttl").Fill("90s"))
		must(t, page.Locator("form[action='/portal/key'] button[type=submit]").Click())
		token, err := page.GetByTestId("token").TextContent()
		must(t, err)
		if res := callTool(t, e.mcpClient(t, token), "weather__"+tool, nil); !res.IsError {
			t.Fatal("the call must be blocked")
		}
	}
	gotoPath(t, page, "/")
	cards := page.Locator("[data-pending-id]")
	must(t, expect.Locator(cards).ToHaveCount(2))
	for _, want := range []string{"Notebook", longLabel, "weather__" + forecastTool, "weather__" + longTool} {
		must(t, expect.Locator(page.GetByTestId("pending")).ToContainText(want))
	}
	ref, err := cards.First().GetByTestId("pending-key-ref").TextContent()
	must(t, err)
	must(t, expect.Locator(page.GetByTestId("key").Filter(playwright.LocatorFilterOptions{HasText: ref})).ToHaveCount(1))

	for _, width := range []int{320, 375, 390, 430, 768, 1024, 1280, 1920} {
		for _, textSize := range []string{"100%", "150%"} {
			must(t, page.SetViewportSize(width, 800))
			_, err := page.Evaluate("size => { document.documentElement.style.fontSize = size }", textSize)
			must(t, err)
			problems, err := page.Evaluate(cardProblems)
			must(t, err)
			if problems != "" {
				t.Errorf("%dpx, text %s: %v", width, textSize, problems)
			}
		}
	}
	assertDecisionFocusOrder(t, page, cards)
}

// assertDecisionFocusOrder tabs through the decisions in reading order.
func assertDecisionFocusOrder(t *testing.T, page playwright.Page, cards playwright.Locator) {
	t.Helper()
	controls := cards.Locator("select,button")
	must(t, controls.First().Focus())
	order := []string{"", "Approve weather only", "Deny", "Approve all servers", alwaysAllow}
	for i, want := range slices.Repeat(order, 2) {
		if want == "" {
			must(t, expect.Locator(controls.Nth(i)).ToHaveValue("default"))
			must(t, expect.Locator(controls.Nth(i)).ToContainText("Default (1m30s)"))
		} else {
			must(t, expect.Locator(controls.Nth(i)).ToHaveText(want))
		}
		must(t, expect.Locator(controls.Nth(i)).ToBeFocused())
		must(t, page.Keyboard().Press("Tab"))
	}
}

func weatherUpstream(t *testing.T) string {
	t.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "weather", Version: "test"}, nil)
	for _, name := range []string{forecastTool, longTool} {
		srv.AddTool(&mcp.Tool{Name: name, InputSchema: map[string]any{"type": "object"}},
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{}, nil
			})
	}
	ts := httptest.NewServer(mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv },
		&mcp.StreamableHTTPOptions{Stateless: true}))
	t.Cleanup(ts.Close)
	return ts.URL
}

func TestUIPendingDurationsSurviveRefresh(t *testing.T) {
	e, page, tokens := portalWithStoppedClock(t, 375, 1, "first", "second")
	cards := page.Locator("[data-pending-id]")
	choice := cards.First().GetByRole("combobox")
	must(t, expect.Locator(choice).ToHaveCount(1))
	_, err := choice.SelectOption(playwright.SelectOptionValues{Labels: &[]string{"1h"}})
	must(t, err)
	must(t, choice.Focus())
	blockCall(t, e, tokens[1])
	onePoll(t, page)
	must(t, expect.Locator(cards).ToHaveCount(2))
	must(t, expect.Locator(choice).ToBeFocused())
	must(t, expect.Locator(choice).ToHaveValue("1h"))
	must(t, expect.Locator(cards.Last().GetByRole("combobox")).ToHaveValue("default"))
	must(t, approveOf(page, "first").Press("Enter"))
	wantApprovalExpiry(t, page, time.Hour)
	gotoPath(t, page, "/")
	all := page.GetByTestId("approve-all")
	_, err = choice.SelectOption(playwright.SelectOptionValues{Labels: &[]string{"24h"}})
	must(t, err)
	must(t, all.GetByRole("button").Press("Enter"))
	wantApprovalExpiry(t, page, 24*time.Hour)
}

func wantApprovalExpiry(t *testing.T, page playwright.Page, d time.Duration) {
	t.Helper()
	until, err := time.Parse(time.RFC3339, attr(t, page, "[data-testid=session] time", "datetime"))
	must(t, err)
	if left := time.Until(until); left < d-time.Minute || left > d {
		t.Errorf("granted %v, want %v", left, d)
	}
}

func TestUISharedApprovalDurationWithoutScript(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{JavaScriptEnabled: playwright.Bool(false)})
	uiAcceptInvite(t, page, logs, "alice")
	blockCall(t, e, uiNewToken(t, page, "tablet"))
	gotoPath(t, page, "/")
	card := page.Locator("[data-pending-id]")
	_, err := card.GetByRole("combobox").SelectOption(playwright.SelectOptionValues{Labels: &[]string{"4h"}})
	must(t, err)
	must(t, card.GetByTestId("approve-all").GetByRole("button").Click())
	must(t, expect.Locator(page.GetByTestId("session")).ToContainText("All servers of the key"))
	wantApprovalExpiry(t, page, 4*time.Hour)
}

// A restart can leave the challenge pending but remove every preset.
func TestUIRemovedApprovalDurationRequiresANewChoice(t *testing.T) {
	e, page, _ := portalWithStoppedClock(t, 375, 1, "first")
	card := page.Locator("[data-pending-id]")
	choice := card.GetByRole("combobox")
	_, err := choice.SelectOption(playwright.SelectOptionValues{Labels: &[]string{"1h"}})
	must(t, err)
	all := card.GetByTestId("approve-all").GetByRole("button")
	must(t, all.Focus())
	cfg, err := os.ReadFile(e.cfg)
	must(t, err)
	base, err := url.Parse(e.base)
	must(t, err)
	port, err := strconv.Atoi(base.Port())
	must(t, err)
	must(t, e.cmd.Process.Kill())
	<-e.exited
	launchOn(t, base.Hostname(), func() int { return port }, &lockedBuffer{}, func(string, int) string {
		return string(cfg) + "\napproval_durations: []\n"
	})
	onePoll(t, page)
	must(t, expect.Locator(card.GetByTestId("code-unavailable")).ToBeVisible())
	must(t, expect.Locator(all).ToBeFocused())
	posts := countPosts(page)
	must(t, page.Keyboard().Press("Enter"))
	must(t, expect.Locator(choice).ToBeFocused())
	must(t, approveOf(page, "first").Press("Enter"))
	must(t, expect.Locator(choice).ToBeFocused())
	if posts.Load() != 0 {
		t.Fatal("approved after the selected duration disappeared")
	}
	_, err = choice.SelectOption(playwright.SelectOptionValues{Values: &[]string{"default"}})
	must(t, err)
	must(t, all.Press("Enter"))
	wantApprovalExpiry(t, page, 8*time.Hour)
}
