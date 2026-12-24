//go:build e2e

package e2e

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/mxschmitt/playwright-go"
)

const (
	oauthCallback  = "http://127.0.0.1:1/cb"
	oauthState     = "desktop + / & flow"
	oauthVerifier  = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
	oauthChallenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
)

// authorizePath builds the client's request with the state first or last.
func authorizePath(stateFirst bool) string {
	state := "state=" + url.QueryEscape(oauthState)
	rest := "response_type=code&client_id=e2e&redirect_uri=" + url.QueryEscape(oauthCallback) +
		"&code_challenge=" + oauthChallenge + "&code_challenge_method=S256"
	if stateFirst {
		return "/oauth/authorize?" + state + "&" + rest
	}
	return "/oauth/authorize?" + rest + "&" + state
}

func clickButton(page playwright.Page, name string) error {
	return page.GetByRole("button", playwright.PageGetByRoleOptions{Name: name, Exact: playwright.Bool(true)}).Click()
}

// clientCallback clicks a button of the consent form and returns the address at
// which the browser reaches the client.
func clientCallback(t *testing.T, page playwright.Page, button string) *url.URL {
	t.Helper()
	callback := make(chan string, 1)
	page.OnRequest(func(r playwright.Request) {
		if strings.HasPrefix(r.URL(), oauthCallback) {
			select {
			case callback <- r.URL():
			default:
			}
		}
	})
	// Nothing listens on the callback, so the click may report a failed navigation.
	_ = clickButton(page, button)
	select {
	case raw := <-callback:
		got, err := url.Parse(raw)
		must(t, err)
		return got
	case <-time.After(10 * time.Second):
		t.Fatal("the browser never reached the client callback")
	}
	return nil
}

// grantAndExchange submits the consent form and exchanges the code that the
// browser carries to the client's callback.
func grantAndExchange(t *testing.T, e *env, page playwright.Page) {
	t.Helper()
	must(t, expect.Locator(page.Locator("form[action='/oauth/consent']")).ToBeVisible())
	must(t, expect.Locator(page.Locator("input[name=state]")).ToHaveValue(oauthState))
	got := clientCallback(t, page, "Grant identity")
	if s := got.Query().Get("state"); s != oauthState {
		t.Fatalf("state %q, want %q", s, oauthState)
	}
	resp, err := e.client.PostForm(e.base+"/oauth/token", url.Values{
		"grant_type": {"authorization_code"}, "client_id": {"e2e"}, "redirect_uri": {oauthCallback},
		"code": {got.Query().Get("code")}, "code_verifier": {oauthVerifier}})
	must(t, err)
	defer func() { _ = resp.Body.Close() }()
	var tok struct {
		AccessToken string `json:"access_token"`
	}
	must(t, json.NewDecoder(resp.Body).Decode(&tok))
	if resp.StatusCode != http.StatusOK || !strings.HasPrefix(tok.AccessToken, "map_") {
		t.Fatalf("token exchange: status %d", resp.StatusCode)
	}
}

func TestUIOAuthRequestSurvivesPasswordLogin(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	const password = "bob-password-1"
	_ = setPasswordViaInvite(t, inviteURL(t, logs, "bob"), password)
	for name, stateFirst := range map[string]bool{"state last": false, "state first": true} {
		t.Run(name, func(t *testing.T) {
			page := newPage(t, e, playwright.BrowserNewContextOptions{})
			gotoPath(t, page, authorizePath(stateFirst))
			must(t, page.Locator("#username").Fill("bob"))
			must(t, page.Locator("#password").Fill(password))
			must(t, clickButton(page, "Log in"))
			grantAndExchange(t, e, page)
		})
	}
}

func TestUIOAuthRequestSurvivesPasskeyLogin(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	addVirtualAuthenticator(t, page)
	uiAcceptInvite(t, page, logs, "bob")
	gotoPath(t, page, "/settings")
	must(t, page.Locator("#passkey-name").Fill("e2e key"))
	must(t, clickButton(page, "Add passkey"))
	must(t, expect.Locator(page.GetByText("Passkey added.")).ToBeVisible())
	must(t, clickButton(page, logoutButton))

	gotoPath(t, page, authorizePath(true))
	must(t, clickButton(page, passkeyButton))
	grantAndExchange(t, e, page)
}

func TestUIExpiredConsentRestarts(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, page, logs, "bob")
	gotoPath(t, page, authorizePath(false))
	must(t, page.Context().ClearCookies())
	must(t, clickButton(page, "Grant identity"))
	must(t, expect.Locator(page.GetByTestId("login-expired")).ToBeVisible())
	must(t, page.Locator("#username").Fill("bob"))
	must(t, page.Locator("#password").Fill("bob-password-1"))
	must(t, clickButton(page, "Log in"))
	grantAndExchange(t, e, page)
}

func TestUICancelledConsentGrantsNothing(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{Viewport: &playwright.Size{Width: 375, Height: 812}})
	uiAcceptInvite(t, page, logs, "bob")
	gotoPath(t, page, authorizePath(false))
	got := clientCallback(t, page, "Cancel").Query()
	if got.Get("error") != "access_denied" || got.Get("state") != oauthState || got.Has("code") {
		t.Fatal("the client did not get access_denied with its state, or it got a code")
	}
	portal, err := page.Context().NewPage() // the first tab still fails to load the callback
	must(t, err)
	gotoPath(t, portal, "/")
	must(t, expect.Locator(portal.GetByTestId("username")).ToHaveText("bob"))
	must(t, expect.Locator(portal.GetByTestId("key")).ToHaveCount(0))
}

// TestUIConsentAfterAnAccountChange changes the login in a second tab while the
// consent page is open.
func TestUIConsentAfterAnAccountChange(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	_ = setPasswordViaInvite(t, inviteURL(t, logs, "alice"), "alice-password-1")
	for _, width := range []int{375, 1280} {
		page := newPage(t, e, playwright.BrowserNewContextOptions{Viewport: &playwright.Size{Width: width, Height: 812}})
		logIn := func(p playwright.Page, user string) {
			t.Helper()
			must(t, p.Context().ClearCookies()) // the login page forwards a logged-in user
			gotoPath(t, p, "/login")
			must(t, p.Locator("#username").Fill(user))
			must(t, p.Locator("#password").Fill(user+"-password-1"))
			must(t, clickButton(p, "Log in"))
			must(t, expect.Locator(p.GetByTestId("username")).ToHaveText(user))
		}
		if width == 375 {
			uiAcceptInvite(t, page, logs, "bob")
		} else {
			logIn(page, "bob")
		}
		gotoPath(t, page, authorizePath(false))
		must(t, page.Locator("#label").Fill("tablet"))
		other, err := page.Context().NewPage()
		must(t, err)
		logIn(other, "alice")

		must(t, clickButton(page, "Grant identity"))
		must(t, expect.Locator(page.GetByTestId("consent-changed")).ToBeVisible())
		must(t, expect.Locator(page.GetByTestId("consent-account")).ToHaveText("alice"))
		must(t, expect.Locator(page.Locator("#label")).ToHaveValue("tablet"))
		gotoPath(t, other, "/")
		must(t, expect.Locator(other.GetByTestId("key")).ToHaveCount(0))
	}
}

// TestUIApprovalLinkExplainsTheGrant opens the signed link of a user who has no
// notification channel, taken from the portal.
func TestUIApprovalLinkExplainsTheGrant(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{Viewport: &playwright.Size{Width: 375, Height: 812}})
	uiAcceptInvite(t, page, logs, "alice")
	token := uiNewToken(t, page, "tablet")
	sess := e.mcpClient(t, token)
	if res := callTool(t, sess, echoTool, map[string]any{textArg: "hi"}); !res.IsError {
		t.Fatal("the call must be blocked")
	}
	gotoPath(t, page, "/")
	must(t, expect.Locator(page.GetByTestId("pending")).ToContainText("Both authorize the whole key"))
	must(t, expect.Locator(page.GetByTestId("pending-code")).ToHaveText(regexp.MustCompile(`^\d{5}$`)))
	must(t, expect.Locator(page.GetByTestId("key").GetByText("no session")).ToBeVisible())
	ref, err := page.GetByTestId("pending-key-ref").TextContent()
	must(t, err)
	gotoPath(t, page, attr(t, page, "[data-pending-id] form[action*='/approve/']", "action"))
	request := page.GetByTestId("request")
	for _, want := range []string{"tablet", ref, echoTool} {
		must(t, expect.Locator(request).ToContainText(want))
	}
	must(t, clickButton(page, "Approve for 8h"))
	must(t, expect.Locator(page.GetByTestId("result")).ToContainText("tell it to try again"))
	if res := callTool(t, sess, echoTool, map[string]any{textArg: "hi"}); res.IsError {
		t.Fatalf("after the approval: %q", textOf(res))
	}
	gotoPath(t, page, "/")
	must(t, expect.Locator(page.GetByTestId("key").GetByText("session open")).ToBeVisible())
}
