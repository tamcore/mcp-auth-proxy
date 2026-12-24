//go:build e2e

package e2e

import (
	"io"
	"testing"

	"github.com/mxschmitt/playwright-go"
)

// clickNotification runs the service worker with a fake scope, presses a
// button of an auth request, and returns what the worker did.
const clickNotification = `async ({ source, action, status }) => {
  const handlers = {}, seen = { posts: 0, closed: 0, shown: [], opened: [] };
  const scope = {
    addEventListener: (type, fn) => (handlers[type] = fn),
    registration: { showNotification: async (title, o) => seen.shown.push([title, o.tag, !!o.actions]) },
    clients: { openWindow: async (url) => seen.opened.push(url) },
  };
  const fetch = async (url, o) => {
    seen.posts += o.method === "POST" && url === "/" + action + "/c1?sig=x" ? 1 : 100;
    if (!status) throw new TypeError("Failed to fetch");
    return { ok: status < 300, status };
  };
  new Function("self", "fetch", source)(scope, fetch);
  const press = async (action, data) => {
    let done;
    const notification = { data, close: () => seen.closed++ };
    handlers.notificationclick({ action, notification, waitUntil: (p) => (done = p) });
    await done;
  };
  await press(action, { approve: "/approve/c1?sig=x", deny: "/deny/c1?sig=x" });
  const result = JSON.stringify(seen);
  await press("", undefined); // a tap on the result
  return result + " " + JSON.stringify(seen.opened);
}`

func TestUINotificationButtonsReportTheResult(t *testing.T) {
	e, _ := startMultiUserEnv(t)
	resp, err := e.client.Get(e.base + "/sw.js")
	must(t, err)
	source, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	must(t, err)
	page := newPage(t, e, playwright.BrowserNewContextOptions{BypassCSP: playwright.Bool(true)})
	gotoPath(t, page, "/login")
	const approve, deny = "approve", "deny"
	for _, tc := range []struct {
		action string
		status int // 0: offline
		title  string
	}{
		{approve, 200, "Approved"},
		{deny, 200, "Denied"},
		{approve, 404, "Request no longer open"},
		{deny, 410, "Request no longer open"},
		{approve, 500, "Approve failed"},
		{deny, 403, "Deny failed"},
		{approve, 0, "Approve: no answer"},
	} {
		got, err := page.Evaluate(clickNotification,
			map[string]any{"source": string(source), "action": tc.action, "status": tc.status})
		must(t, err)
		want := `{"posts":1,"closed":1,"shown":[["` + tc.title + `","/` + tc.action +
			`/c1?sig=x",false]],"opened":[]} ["/"]`
		if got != want {
			t.Errorf("%s, status %d: got %v, want %s", tc.action, tc.status, got, want)
		}
	}
}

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

func TestUIFailedDeviceRegistrationKeepsAWorkingDevice(t *testing.T) {
	e, logs := startMultiUserEnv(t)
	setup := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, setup, logs, "alice")
	cookies, err := setup.Context().Cookies()
	must(t, err)
	const off = "gets no notifications"
	for existing, tc := range map[string]struct{ steps, endpoint, status string }{
		"current":  {`[]`, "https://push.example/old", "it stays enabled"},
		"outdated": {`["unsubscribe old","subscribe","unsubscribe new"]`, "https://push.example/new", off},
		"none":     {`["subscribe","unsubscribe new"]`, "https://push.example/new", off},
	} {
		page := newPage(t, e, playwright.BrowserNewContextOptions{})
		for _, c := range cookies {
			must(t, page.Context().AddCookies([]playwright.OptionalCookie{c.ToOptionalCookie()}))
		}
		must(t, page.AddInitScript(playwright.Script{Content: playwright.String(
			`const EXISTING = "` + existing + `";` + fakePush)}))
		sent := make(chan string, 2)
		must(t, page.Route("**/portal/push/subscribe", func(r playwright.Route) {
			var body struct{ Endpoint string }
			_ = r.Request().PostDataJSON(&body)
			sent <- body.Endpoint
			_ = r.Fulfill(playwright.RouteFulfillOptions{Status: playwright.Int(400),
				ContentType: playwright.String("application/json"), Body: `{"error":"test push failed"}`})
		}))
		gotoPath(t, page, "/settings")
		must(t, page.Locator("[data-push-enable]").Click())
		must(t, expect.Locator(page.Locator("[data-push-status]")).ToContainText(tc.status))
		steps, err := page.Evaluate("() => JSON.stringify(window.pushLog)")
		must(t, err)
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
	must(t, page.Route("**/portal/push/subscribe", func(r playwright.Route) { waiting <- r }))
	button := page.Locator("[data-push-enable]")
	log := func() any {
		t.Helper()
		steps, err := page.Evaluate("() => JSON.stringify(window.pushLog)")
		must(t, err)
		return steps
	}
	for _, width := range []int{375, 1280} {
		must(t, page.SetViewportSize(width, 800))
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
		if got := log(); len(waiting) != 0 || got != `["subscribe","unsubscribe new"]` {
			t.Fatalf("%dpx: %d more registrations were sent, steps %v", width, len(waiting), got)
		}

		must(t, button.Focus())
		must(t, page.Keyboard().Press("Enter"))
		retry := <-waiting
		if got := log(); got != `["subscribe","unsubscribe new","subscribe"]` {
			t.Fatalf("%dpx: steps of the retry: %v", width, got)
		}
		must(t, fulfill(retry, 200, `{"id":"ps_1"}`))
		_, err := page.WaitForFunction("() => window.pushLog.length === 0", nil) // the page reloaded
		must(t, err)
		if len(waiting) != 0 {
			t.Fatalf("%dpx: %d more registrations after the retry", width, len(waiting))
		}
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
	setup := newPage(t, e, playwright.BrowserNewContextOptions{})
	uiAcceptInvite(t, setup, logs, "alice")
	cookies, err := setup.Context().Cookies()
	must(t, err)
	for name, answers := range map[string][]bool{ // for the first, the second and the retried registration
		"first fails":      {false, true},
		"second fails":     {true, false},
		"both fail, retry": {false, false, true},
	} {
		t.Run(name, func(t *testing.T) {
			first := newPage(t, e, playwright.BrowserNewContextOptions{})
			for _, c := range cookies {
				must(t, first.Context().AddCookies([]playwright.OptionalCookie{c.ToOptionalCookie()}))
			}
			must(t, first.Context().AddInitScript(playwright.Script{Content: playwright.String(sharedPush)}))
			waiting := make(chan playwright.Route, 4)
			must(t, first.Context().Route("**/portal/push/subscribe", func(r playwright.Route) { waiting <- r }))
			second, err := first.Context().NewPage()
			must(t, err)
			stored := ""
			answer := func(ok bool) {
				t.Helper()
				r := <-waiting
				var body struct{ Endpoint string }
				must(t, r.Request().PostDataJSON(&body))
				if !ok {
					must(t, fulfill(r, 400, `{"error":"test push failed"}`))
					return
				}
				stored = body.Endpoint
				must(t, fulfill(r, 200, `{"id":"ps_1"}`))
			}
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
				answer(ok)
			}
			if len(answers) == 3 {
				must(t, expect.Locator(second.Locator("[data-push-status]")).ToContainText("gets no notifications"))
				must(t, second.Locator("[data-push-enable]").Click())
				answer(answers[2])
			}
			_, err = second.WaitForFunction("async () => (await navigator.locks.query()).held.length === 0", nil)
			must(t, err)
			current, err := browserSubscription(first)
			must(t, err)
			if stored == "" || current != stored {
				t.Errorf("the browser has %q, the server stored %q", current, stored)
			}
		})
	}
}

func browserSubscription(page playwright.Page) (any, error) {
	return page.Evaluate(`() => {
  const name = localStorage.getItem("test-subscription");
  return name ? "https://push.example/" + name : "";
}`)
}
