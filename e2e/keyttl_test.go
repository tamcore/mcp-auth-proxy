//go:build e2e

package e2e

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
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
		create, set string
		want        time.Duration
	}{
		"shorter":       {"8h", "5m", 5 * time.Minute},
		"longer":        {"5m", "12h", 12 * time.Hour},
		"reset default": {"5m", "", 8 * time.Hour},
	} {
		for _, warm := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/warm=%t", name, warm), func(t *testing.T) {
				label := fmt.Sprintf("%s-%t", strings.ReplaceAll(name, " ", "-"), warm)
				token := uiCreateKeyWithTTL(t, page, label, tc.create)
				var sess *mcp.ClientSession
				if warm {
					sess = e.mcpClient(t, token)
					_, err := sess.ListTools(t.Context(), nil)
					must(t, err)
				}
				uiEditTTL(t, page, label, tc.set)
				if !warm {
					sess = e.mcpClient(t, token)
				}
				if res := callTool(t, sess, echoTool, map[string]any{textArg: "hi"}); !res.IsError {
					t.Fatal("the call must be blocked")
				}
				gotoPath(t, page, "/")
				code, err := page.GetByTestId("pending").Filter(
					playwright.LocatorFilterOptions{HasText: label}).GetByTestId("pending-code").TextContent()
				must(t, err)
				start := time.Now()
				msg := textOf(callTool(t, sess, authTool, map[string]any{otpArg: code}))
				assertGrantedFor(t, msg, start, tc.want)
			})
		}
	}
}

func uiCreateKeyWithTTL(t *testing.T, page playwright.Page, label, ttl string) string {
	t.Helper()
	gotoPath(t, page, "/")
	must(t, page.Locator("#label").Fill(label))
	must(t, page.Locator("#ttl").Fill(ttl))
	must(t, page.GetByRole("button", playwright.PageGetByRoleOptions{Name: createKeyButton}).Click())
	token, err := page.GetByTestId("token").TextContent()
	must(t, err)
	return token
}

func uiEditTTL(t *testing.T, page playwright.Page, label, ttl string) {
	t.Helper()
	gotoPath(t, page, "/")
	key := page.GetByTestId("key").Filter(playwright.LocatorFilterOptions{HasText: label})
	openManage(t, key)
	must(t, key.GetByText("Edit session TTL").Click())
	must(t, key.Locator("input[name=ttl]").Fill(ttl))
	must(t, key.GetByRole("button", playwright.LocatorGetByRoleOptions{Name: "Save TTL"}).Click())
	must(t, expect.Locator(key.Locator("input[name=ttl]")).ToHaveValue(ttl))
}

func assertGrantedFor(t *testing.T, msg string, start time.Time, want time.Duration) {
	t.Helper()
	when, _, ok := strings.Cut(strings.TrimPrefix(msg, "Session authorized until "), ". It covers")
	if !ok {
		t.Fatalf("no expiry in the auth result %q", msg)
	}
	at, err := time.Parse(time.RFC3339, when)
	must(t, err)
	if d := at.Sub(start); d < want-ttlSkew || d > want+ttlSkew {
		t.Fatalf("granted for %s, want %s", d.Round(time.Second), want)
	}
}
