//go:build e2e

package e2e

import (
	"cmp"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

const (
	subscribeRoute = "**/portal/push/subscribe"
	deviceStored   = `{"id":"ps_0123456789abcdef"}`
)

// loginCopier logs alice in once and returns a function that opens a page in a
// new browser context with that login.
func loginCopier(t *testing.T, e *env, logs *lockedBuffer) func() playwright.Page {
	t.Helper()
	setup := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, setup, logs, "alice")
	cookies, err := setup.Context().Cookies()
	must(t, err)
	return func() playwright.Page {
		page := newPage(t, e, playwright.BrowserNewContextOptions{})
		for _, c := range cookies {
			must(t, page.Context().AddCookies([]playwright.OptionalCookie{c.ToOptionalCookie()}))
		}
		return page
	}
}

// subscribedAndRemoved are the steps of a new subscription that failed.
const subscribedAndRemoved = `["subscribe","unsubscribe new"]`

// fakePush replaces the browser's push API. window.pushLog records each step.
const fakePush = `(() => {
  const log = (window.pushLog = []);
  const bytes = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)).buffer;
  const make = (name, key) => ({
    options: { applicationServerKey: key },
    unsubscribe: async () => { log.push("unsubscribe " + name); current = null; return true; },
    toJSON: () => ({ endpoint: "https://push.example/" + name, keys: { p256dh: "x", auth: "y" } }),
  });
  let current = null;
  const pushManager = {
    getSubscription: async () => {
      const key = document.querySelector("[data-push-enable]").dataset.pushEnable;
      if (EXISTING === "current") current = make("old", bytes(key));
      if (EXISTING === "outdated") current = make("old", new Uint8Array(65).buffer);
      return current;
    },
    subscribe: async (o) => { log.push("subscribe"); return (current = make("new", o.applicationServerKey)); },
  };
  const reg = { pushManager };
  const serviceWorker = { register: async () => reg, ready: Promise.resolve(reg) };
  Object.defineProperty(navigator, "serviceWorker", { value: serviceWorker });
  window.PushManager = function () {};
  window.Notification = { requestPermission: async () => "granted" };
})()`

func pushSteps(t *testing.T, page playwright.Page) any {
	t.Helper()
	steps, err := page.Evaluate("() => JSON.stringify(window.pushLog)")
	must(t, err)
	return steps
}

func TestUIFailedDeviceRegistrationKeepsAWorkingDevice(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	login := loginCopier(t, e, logs)
	const off = "gets no notifications"
	for existing, tc := range map[string]struct{ steps, endpoint, status string }{
		"current":  {`[]`, "https://push.example/old", "it stays enabled"},
		"outdated": {`["unsubscribe old","subscribe","unsubscribe new"]`, "https://push.example/new", off},
		"none":     {subscribedAndRemoved, "https://push.example/new", off},
	} {
		page := login()
		must(t, page.AddInitScript(playwright.Script{Content: playwright.String(
			`const EXISTING = "` + existing + `";` + fakePush)}))
		sent := make(chan string, 2)
		must(t, page.Route(subscribeRoute, func(r playwright.Route) {
			var body struct{ Endpoint string }
			_ = r.Request().PostDataJSON(&body)
			sent <- body.Endpoint
			_ = r.Fulfill(playwright.RouteFulfillOptions{Status: playwright.Int(400),
				ContentType: playwright.String("application/json"), Body: `{"error":"test push failed"}`})
		}))
		gotoPath(t, page, "/settings")
		must(t, page.Locator("[data-push-enable]").Click())
		must(t, expect.Locator(page.Locator("[data-push-status]")).ToContainText(tc.status))
		steps := pushSteps(t, page)
		if steps != tc.steps {
			t.Errorf("%s: steps %v, want %s", existing, steps, tc.steps)
		}
		if got := <-sent; got != tc.endpoint || len(sent) != 0 {
			t.Errorf("%s: registered %q, want %q once", existing, got, tc.endpoint)
		}
	}
}

// TestUIRepeatedDeviceActivationRunsOnce presses Enable again while the first
// registration waits for its answer, then retries after a failure.
func TestUIRepeatedDeviceActivationRunsOnce(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{})
	must(t, page.AddInitScript(playwright.Script{Content: playwright.String(
		`const EXISTING = "kept";` + fakePush)}))
	uiAcceptInvite(t, page, logs, "alice")
	waiting := make(chan playwright.Route, 4)
	must(t, page.Route(subscribeRoute, func(r playwright.Route) { waiting <- r }))
	for _, width := range []int{375, 1280} {
		must(t, page.SetViewportSize(width, 800))
		repeatActivation(t, page, waiting)
	}
}

func repeatActivation(t *testing.T, page playwright.Page, waiting <-chan playwright.Route) {
	t.Helper()
	button := page.Locator("[data-push-enable]")
	gotoPath(t, page, "/settings")
	must(t, button.Click())
	first := <-waiting
	must(t, button.Click())
	must(t, button.Focus())
	must(t, page.Keyboard().Press("Enter"))
	must(t, expect.Locator(button).ToHaveAttribute("aria-busy", "true"))
	must(t, fulfill(first, 400, `{"error":"test push failed"}`))
	must(t, expect.Locator(page.Locator("[data-push-status]")).ToContainText("gets no notifications"))
	must(t, expect.Locator(button).ToHaveAttribute("aria-busy", "false"))
	if got := pushSteps(t, page); len(waiting) != 0 || got != subscribedAndRemoved {
		t.Fatalf("%d more registrations were sent, steps %v", len(waiting), got)
	}

	must(t, button.Focus())
	must(t, page.Keyboard().Press("Enter"))
	retry := <-waiting
	if got := pushSteps(t, page); got != `["subscribe","unsubscribe new","subscribe"]` {
		t.Fatalf("steps of the retry: %v", got)
	}
	must(t, fulfill(retry, 200, deviceStored))
	_, err := page.WaitForFunction("() => window.pushLog.length === 0", nil) // the page reloaded
	must(t, err)
	if len(waiting) != 0 {
		t.Fatalf("%d more registrations after the retry", len(waiting))
	}
}

// sharedPush is a push API whose subscription all tabs of a browser share.
const sharedPush = `(() => {
  const NAME = "test-subscription";
  const made = () => Number(localStorage.getItem("test-made") || 0);
  const bytes = (s) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0)).buffer;
  const wrap = (name) => name && {
    options: { applicationServerKey: bytes(document.querySelector("[data-push-enable]").dataset.pushEnable) },
    unsubscribe: async () => { if (localStorage.getItem(NAME) === name) localStorage.removeItem(NAME); return true; },
    toJSON: () => ({ endpoint: "https://push.example/" + name, keys: { p256dh: "x", auth: "y" } }),
  };
  const reg = { pushManager: {
    getSubscription: async () => wrap(localStorage.getItem(NAME)),
    subscribe: async () => {
      localStorage.setItem("test-made", made() + 1);
      localStorage.setItem(NAME, "sub" + made());
      return wrap(localStorage.getItem(NAME));
    },
  } };
  const serviceWorker = { register: async () => reg, ready: Promise.resolve(reg) };
  Object.defineProperty(navigator, "serviceWorker", { value: serviceWorker });
  window.PushManager = function () {};
  window.Notification = { requestPermission: async () => "granted" };
})()`

// TestUITwoTabsEnableTheDevice starts a registration in a second tab while the
// first one waits for its answer. Whatever fails, the browser ends with the
// subscription that the server stored.
func TestUITwoTabsEnableTheDevice(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	login := loginCopier(t, e, logs)
	for name, answers := range map[string][]bool{ // for the first, the second and the retried registration
		"first fails":      {false, true},
		"second fails":     {true, false},
		"both fail, retry": {false, false, true},
	} {
		t.Run(name, func(t *testing.T) { enableInTwoTabs(t, login(), answers) })
	}
}

func enableInTwoTabs(t *testing.T, first playwright.Page, answers []bool) {
	t.Helper()
	must(t, first.Context().AddInitScript(playwright.Script{Content: playwright.String(sharedPush)}))
	waiting := make(chan playwright.Route, 4)
	must(t, first.Context().Route(subscribeRoute, func(r playwright.Route) { waiting <- r }))
	second, err := first.Context().NewPage()
	must(t, err)
	observer, err := first.Context().NewPage() // the other tabs reload after a success
	must(t, err)
	gotoPath(t, observer, "/settings")
	stored := ""
	for _, page := range []playwright.Page{first, second} {
		gotoPath(t, page, "/settings")
		must(t, page.Locator("[data-push-enable]").Click())
	}
	_, err = second.WaitForFunction(
		"async () => (await navigator.locks.query()).pending.some((l) => l.name === 'enable-push')", nil)
	must(t, err)
	if len(waiting) > 1 {
		t.Fatal("both tabs registered at the same time")
	}
	for _, ok := range answers[:2] {
		stored = cmp.Or(answerRegistration(t, <-waiting, ok), stored)
	}
	if len(answers) == 3 {
		must(t, expect.Locator(second.Locator("[data-push-status]")).ToContainText("gets no notifications"))
		must(t, second.Locator("[data-push-enable]").Click())
		stored = cmp.Or(answerRegistration(t, <-waiting, answers[2]), stored)
	}
	_, err = observer.WaitForFunction(
		"async () => { const l = await navigator.locks.query(); return !l.held.length && !l.pending.length; }", nil)
	must(t, err)
	current, err := browserSubscription(observer)
	must(t, err)
	if stored == "" || current != stored {
		t.Errorf("the browser has %q, the server stored %q", current, stored)
	}
}

// answerRegistration returns the endpoint that the server stored, empty after a
// failure.
func answerRegistration(t *testing.T, r playwright.Route, ok bool) string {
	t.Helper()
	var body struct{ Endpoint string }
	must(t, r.Request().PostDataJSON(&body))
	if !ok {
		must(t, fulfill(r, 400, `{"error":"test push failed"}`))
		return ""
	}
	must(t, fulfill(r, 200, deviceStored))
	return body.Endpoint
}

func browserSubscription(page playwright.Page) (any, error) {
	return page.Evaluate(`() => {
  const name = localStorage.getItem("test-subscription");
  return name ? "https://push.example/" + name : "";
}`)
}

// TestUIDeviceRegistrationNeedsAClearAnswer has a signed-out browser and
// answers with status 200 that do not confirm a registration.
func TestUIDeviceRegistrationNeedsAClearAnswer(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	login := loginCopier(t, e, logs)
	const unclear = "unexpected answer"
	for existing, device := range map[string]struct{ steps, state string }{
		"current": {`[]`, "it stays enabled"},
		"none":    {subscribedAndRemoved, "gets no notifications"},
	} {
		for name, tc := range map[string]struct {
			body *string // nil: signed out, answered by the real server
			want string
		}{
			"signed out": {nil, "you are signed out"},
			"empty":      {playwright.String(`{}`), unclear},
			"null":       {playwright.String(`null`), unclear},
			"a page":     {playwright.String(`<!doctype html><title>Log in</title>`), unclear},
			"a number":   {playwright.String(`{"id":7}`), unclear},
			"a list":     {playwright.String(`{"id":["ps_0123456789abcdef"]}`), unclear},
			"a prefix":   {playwright.String(`{"id":"ps_"}`), unclear},
			"wrong form": {playwright.String(`{"id":"ps_ invalid"}`), unclear},
		} {
			page := login()
			must(t, page.AddInitScript(playwright.Script{Content: playwright.String(
				`const EXISTING = "` + existing + `";` + fakePush)}))
			gotoPath(t, page, "/settings")
			if tc.body == nil {
				must(t, page.Context().ClearCookies())
			} else {
				must(t, page.Route(subscribeRoute, func(r playwright.Route) { _ = fulfill(r, 200, *tc.body) }))
			}
			must(t, page.Locator("[data-push-enable]").Click())
			status := page.Locator("[data-push-status]")
			must(t, expect.Locator(status).ToContainText(tc.want))
			must(t, expect.Locator(status).ToContainText(device.state))
			steps := pushSteps(t, page)
			if steps != device.steps {
				t.Errorf("%s subscription, %s: steps %v, want %s", existing, name, steps, device.steps)
			}
			if tc.body == nil {
				continue
			}
			must(t, page.Unroute(subscribeRoute))
			must(t, page.Route(subscribeRoute, func(r playwright.Route) { _ = fulfill(r, 200, deviceStored) }))
			must(t, page.Locator("[data-push-enable]").Click())
			must(t, expect.Locator(status).ToHaveText("")) // the page reloaded
		}
	}
}

// TestUINoActivationWithoutLocks presses Enable in two tabs of a browser that
// cannot coordinate them.
func TestUINoActivationWithoutLocks(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	login := loginCopier(t, e, logs)
	for _, subscription := range []string{"", "sub1"} {
		first := login()
		requests := make(chan playwright.Route, 4)
		must(t, first.Context().Route(subscribeRoute, func(r playwright.Route) { requests <- r }))
		must(t, first.Context().AddInitScript(playwright.Script{Content: playwright.String(sharedPush +
			`; Object.defineProperty(navigator, "locks", { value: undefined })`)}))
		second, err := first.Context().NewPage()
		must(t, err)
		for _, page := range []playwright.Page{first, second} {
			gotoPath(t, page, "/settings")
		}
		_, err = first.Evaluate("(name) => name && localStorage.setItem('test-subscription', name)", subscription)
		must(t, err)
		for range 2 { // the second round is a retry
			for _, page := range []playwright.Page{first, second} {
				must(t, page.Locator("[data-push-enable]").Click())
				must(t, expect.Locator(page.Locator("[data-push-status]")).ToContainText("Nothing was changed."))
				must(t, expect.Locator(page.Locator("[data-push-enable]")).ToHaveAttribute("aria-busy", "false"))
			}
		}
		kept, err := browserSubscription(first)
		must(t, err)
		want := ""
		if subscription != "" {
			want = "https://push.example/" + subscription
		}
		if kept != want || len(requests) != 0 {
			t.Errorf("subscription %v after %d requests, want %q after none", kept, len(requests), want)
		}
	}
}
