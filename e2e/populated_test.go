//go:build e2e

package e2e

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// longName returns a name of 70 characters without a place to break it.
func longName(prefix string) string { return prefix + strings.Repeat("x", 70-len(prefix)) }

func openStore(t *testing.T, e *env) *store.Store {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(e.state, "proxy.db"))
	must(t, err)
	t.Cleanup(func() { _ = st.Close() })
	return st
}

// seedKeys adds keys from..to of alice: with and without a session, with
// networks, and from the sixth on some that are revoked.
func seedKeys(t *testing.T, st *store.Store, from, to int, label func(int) string) {
	t.Helper()
	owner, err := st.UserByName(t.Context(), "alice")
	must(t, err)
	now := time.Now().UTC()
	for i := from; i < to; i++ {
		id := fmt.Sprintf("k_seed_%d", i)
		key := &store.Key{ID: id, Kind: store.KeyKindStatic, Label: label(i), SecretHash: id, CreatedAt: now,
			Upstreams: []string{"echo"}, UserID: &owner.ID}
		if i%4 == 1 {
			key.AllowedCIDRs = []netip.Prefix{netip.MustParsePrefix("2001:db8:1234:5678::/64")}
			key.TrustedCIDRs = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
		}
		must(t, st.CreateKey(t.Context(), key))
		must(t, st.MarkKeyUsed(t.Context(), id, now))
		switch {
		case i%6 == 5:
			must(t, st.RevokeKey(t.Context(), id, now))
		case i%2 == 0:
			must(t, st.GrantSession(t.Context(), &store.Session{KeyID: id, Scope: store.AllServers(), CreatedAt: now,
				ExpiresAt: now.Add(time.Hour), Origin: store.OriginOTP}, store.Grant{}))
		}
	}
}

// openManage opens the controls of a key.
func openManage(t *testing.T, key playwright.Locator) {
	t.Helper()
	must(t, key.GetByTestId("manage").Locator("> summary").Click())
}

// outOfSight names what is wider than its box or the window. Text for screen
// readers and typed text in inputs do not count.
const outOfSight = `() => {
  const root = document.documentElement;
  const out = [...document.querySelectorAll("main *")].filter((el) =>
    el.checkVisibility() && !el.closest(".sr-only, input") &&
    ((el.clientWidth && el.scrollWidth > el.clientWidth) || el.getBoundingClientRect().right > root.clientWidth));
  if (root.scrollWidth > root.clientWidth) out.push(root);
  return out.map((el) => el.tagName + " " + el.className + " " + el.textContent.trim().slice(0, 40)).join("\n");
}`

func wantAllInSight(t *testing.T, page playwright.Page, name string) {
	t.Helper()
	got, err := page.Evaluate(outOfSight)
	must(t, err)
	if got != "" {
		t.Errorf("%s: out of sight:\n%v", name, got)
	}
}

// wantReached follows a link at the top of the portal to its section; the next
// Tab stop must be the first control there.
func wantReached(t *testing.T, page playwright.Page, link, section, control string) {
	t.Helper()
	gotoPath(t, page, "/")
	to := page.GetByRole("link", playwright.PageGetByRoleOptions{Name: link, Exact: playwright.Bool(true)})
	must(t, expect.Locator(to).ToBeInViewport())
	must(t, to.Click())
	must(t, expect.Locator(page.Locator(section)).ToBeFocused())
	must(t, expect.Locator(page.Locator(section)).ToBeInViewport())
	must(t, page.Keyboard().Press("Tab"))
	must(t, expect.Locator(page.Locator(control).First()).ToBeFocused())
}

func TestUIManagementIsOneActionAwayWithManyKeys(t *testing.T) {
	for name, label := range map[string]func(int) string{
		"normal labels": func(i int) string { return fmt.Sprintf("Claude on laptop %d", i) },
		"long labels":   func(i int) string { return longName(fmt.Sprintf("claude_%d_", i)) },
	} {
		t.Run(name, func(t *testing.T) {
			e, logs := startMultiUserEnv(t)
			page := newPage(t, e, playwright.BrowserNewContextOptions{})
			uiAcceptInvite(t, page, logs, "alice")
			st, keys := openStore(t, e), page.GetByTestId("key")
			seeded := 0
			for _, count := range []int{0, 1, 6, 25} {
				seedKeys(t, st, seeded, count, label)
				seeded = count
				for _, width := range []int{320, 375, 1440} {
					must(t, page.SetViewportSize(width, 800))
					wantReached(t, page, createKeyButton, "#create", "#label")
					wantReached(t, page, "Servers", "#servers", "[data-tools]")
					must(t, expect.Locator(keys).ToHaveCount(count))
					must(t, expect.Locator(page.GetByText("Authorize now").Locator("visible=true")).ToHaveCount(0))
					wantAllInSight(t, page, fmt.Sprintf("%d keys at %dpx", count, width))
					if count > 0 {
						openManage(t, keys.Filter(playwright.LocatorFilterOptions{HasText: label(0)}).First())
						wantAllInSight(t, page, fmt.Sprintf("%d keys at %dpx, one open", count, width))
					}
				}
			}
		})
	}
}

// wantStops tabs from the focused control and compares the texts of the stops.
func wantStops(t *testing.T, page playwright.Page, want ...string) {
	t.Helper()
	for _, text := range want {
		must(t, page.Keyboard().Press("Tab"))
		must(t, expect.Locator(page.Locator("main :focus")).ToHaveText(text))
	}
}

func TestUIPendingFirstAndKeyboardOrderWithManyKeys(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	waiting := longName("waiting_")
	token := uiNewToken(t, page, waiting)
	seedKeys(t, openStore(t, e), 0, 6, func(i int) string { return longName(fmt.Sprintf("other_%d_", i)) })
	blockCall(t, e, token)
	key := page.GetByTestId("key").Filter(playwright.LocatorFilterOptions{HasText: waiting})
	ref, err := key.GetByTestId("key-ref").TextContent()
	must(t, err)
	ref, _, _ = strings.Cut(ref, " ")
	manage := "Manage key " + waiting + " " + ref + " ▾"
	for _, width := range []int{320, 375, 1440} {
		must(t, page.SetViewportSize(width, 800))
		gotoPath(t, page, "/")
		must(t, expect.Locator(page.Locator("main section").First()).ToHaveAttribute("data-testid", "pending"))
		wantAllInSight(t, page, fmt.Sprintf("a request at %dpx", width))
		after, err := page.GetByTestId("pending").Evaluate(`el =>
  el.getBoundingClientRect().bottom <= document.querySelector("a[href='#create']").getBoundingClientRect().top`, nil)
		must(t, err)
		if after != true {
			t.Errorf("%dpx: portal links precede the requests visually but follow them in the tab order", width)
		}
		must(t, page.GetByRole("link", playwright.PageGetByRoleOptions{Name: settingsLink}).Focus())
		const durations = "Default (8h) 1h4h8h24h"
		wantStops(t, page, durations, "Approve echo only", "Deny", "Approve all servers",
			"Always allow", createKeyButton, "Servers",
			"When does a call need a code?")
		must(t, key.GetByTestId("manage").Locator("> summary").Focus())
		must(t, expect.Locator(page.Locator("main :focus")).ToHaveText(manage))
		must(t, page.Keyboard().Press("Enter"))
		wantStops(t, page, sessionChoices, authorizeButton, "Authorize for a custom time", "Edit servers", "Edit session TTL",
			"Edit networks", revokeButton)
	}

	chooseSession(t, key, echoOnly)
	must(t, button(key, authorizeButton).Focus())
	must(t, page.Keyboard().Press("Enter"))
	must(t, expect.Locator(key.GetByText("session open")).ToBeVisible())
	must(t, expect.Locator(key).ToBeFocused())
	must(t, expect.Locator(key).ToBeInViewport())
	must(t, expect.Locator(key.GetByText("End session")).ToBeHidden())
	wantStops(t, page, manage)
}

func TestUIManageAKeyWithoutScript(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{JavaScriptEnabled: playwright.Bool(false),
		Viewport: &playwright.Size{Width: 320, Height: 800}})
	uiAcceptInvite(t, page, logs, "alice")
	uiNewToken(t, page, "notebook")
	key := page.GetByTestId("key")
	ttl, save := key.Locator("input[name=ttl]"), key.GetByText("Save TTL")
	openManage(t, key)
	must(t, key.GetByText("Edit session TTL").Click())
	must(t, ttl.Fill("30s"))
	must(t, save.Click())
	must(t, expect.Locator(key.Locator("#form-error")).ToHaveText(ttlError))
	must(t, expect.Locator(ttl).ToBeVisible())
	must(t, expect.Locator(ttl).ToHaveValue("30s"))
	must(t, ttl.Fill("2h"))
	must(t, save.Click())
	must(t, expect.Locator(key.GetByTestId("key-activity")).ToContainText("session 2h"))
	must(t, expect.Locator(ttl).ToBeHidden())
}
