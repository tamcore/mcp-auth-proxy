//go:build e2e

package e2e

import (
	"strings"
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"
)

const (
	createKeyButton = "Create key"
	ttlSkew         = 2 * time.Second
)

// TestUIEditedTTLAppliesToTheNextGrant edits the key's TTL in the portal and
// authorizes with the one-time code, before and after the client listed tools.
func TestUIEditedTTLAppliesToTheNextGrant(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "alice")
	for name, tc := range map[string]struct {
		warm        bool
		create, set string
		want        time.Duration
	}{
		"cold shorter":       {false, "8h", "5m", 5 * time.Minute},
		"warm shorter":       {true, "8h", "5m", 5 * time.Minute},
		"warm longer":        {true, "5m", "12h", 12 * time.Hour},
		"warm reset default": {true, "5m", "", 8 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			label := strings.ReplaceAll(name, " ", "-")
			gotoPath(t, page, "/")
			must(t, page.Locator("#label").Fill(label))
			must(t, page.Locator("#ttl").Fill(tc.create))
			must(t, page.GetByRole("button", playwright.PageGetByRoleOptions{Name: createKeyButton}).Click())
			token, err := page.GetByTestId("token").TextContent()
			must(t, err)
			gotoPath(t, page, "/")
			sess := e.mcpClient(t, token)
			if tc.warm {
				_, err := sess.ListTools(t.Context(), nil)
				must(t, err)
			}
			key := page.GetByTestId("key").Filter(playwright.LocatorFilterOptions{HasText: label})
			must(t, key.GetByText("Edit session TTL").Click())
			must(t, key.Locator("input[name=ttl]").Fill(tc.set))
			must(t, key.GetByRole("button", playwright.LocatorGetByRoleOptions{Name: "Save TTL"}).Click())
			must(t, expect.Locator(key.Locator("input[name=ttl]")).ToHaveCount(1))

			if res := callTool(t, sess, echoTool, map[string]any{textArg: "hi"}); !res.IsError {
				t.Fatal("the call must be blocked")
			}
			gotoPath(t, page, "/")
			code, err := page.GetByTestId("pending").Filter(
				playwright.LocatorFilterOptions{HasText: label}).GetByTestId("pending-code").TextContent()
			must(t, err)
			start := time.Now()
			assertGrantedFor(t, textOf(callTool(t, sess, authTool, map[string]any{otpArg: code})), start, tc.want)
		})
	}
}

func assertGrantedFor(t *testing.T, msg string, start time.Time, want time.Duration) {
	t.Helper()
	when, _, ok := strings.Cut(strings.TrimPrefix(msg, "Session authorized until "), ". Retry")
	if !ok {
		t.Fatalf("no expiry in the auth result %q", msg)
	}
	at, err := time.Parse(time.RFC3339, when)
	must(t, err)
	if d := at.Sub(start); d < want-ttlSkew || d > want+ttlSkew {
		t.Fatalf("granted for %s, want %s", d.Round(time.Second), want)
	}
}
