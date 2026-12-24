//go:build e2e

package e2e

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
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
    seen.posts += o.method === "POST" && o.redirect === "manual" && url === "/" + action + "/c1?sig=x" ? 1 : 100;
    if (!status) throw new TypeError("Failed to fetch");
    if (status === 302) return { ok: false, status: 0, type: "opaqueredirect" };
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

func workerSource(t *testing.T, e *env) string {
	t.Helper()
	resp, err := e.client.Get(e.base + "/sw.js")
	must(t, err)
	source, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	must(t, err)
	return string(source)
}

func TestUINotificationButtonsReportTheResult(t *testing.T) {
	e, _ := startMultiUserEnv(t)
	source := workerSource(t, e)
	page := newPage(t, e, playwright.BrowserNewContextOptions{BypassCSP: playwright.Bool(true)})
	gotoPath(t, page, "/login")
	for _, tc := range []struct {
		action string
		status int // 0: offline
		title  string
	}{
		{approveAction, 200, approvedTitle},
		{denyAction, 200, deniedTitle},
		{approveAction, 404, "Request no longer open"},
		{denyAction, 410, "Request no longer open"},
		{approveAction, 500, "Approve failed"},
		{denyAction, 403, "Deny failed"},
		{approveAction, 0, "Approve: no answer"},
		{approveAction, 302, "Approve: no clear answer"},
		{denyAction, 302, "Deny: no clear answer"},
	} {
		got, err := page.Evaluate(clickNotification,
			map[string]any{"source": source, "action": tc.action, "status": tc.status})
		must(t, err)
		want := `{"posts":1,"closed":1,"shown":[["` + tc.title + `","/` + tc.action +
			`/c1?sig=x",false]],"opened":[]} ["/"]`
		if got != want {
			t.Errorf("%s, status %d: got %v, want %s", tc.action, tc.status, got, want)
		}
	}
}

// clickWithRealFetch runs the worker's decision against real servers and
// returns the title of the result.
const clickWithRealFetch = `async ({ source, action, url }) => {
  let click, title;
  const scope = {
    addEventListener: (type, fn) => type === "notificationclick" && (click = fn),
    registration: { showNotification: async (t) => (title = t) },
  };
  new Function("self", source)(scope);
  let done;
  const notification = { data: { [action]: url }, close: () => {} };
  click({ action, notification, waitUntil: (p) => (done = p) });
  await done;
  return title;
}`

// redirectingServer answers with the status in "code" and redirects to a second
// server. It counts the requests at both.
func redirectingServer(t *testing.T) (address string, first, second *atomic.Int32) {
	t.Helper()
	first, second = new(atomic.Int32), new(atomic.Int32)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		second.Add(1)
		w.Header().Set("Access-Control-Allow-Origin", "*")
	}))
	t.Cleanup(target.Close)
	redirecting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		first.Add(1)
		w.Header().Set("Access-Control-Allow-Origin", "*")
		code, err := strconv.Atoi(r.URL.Query().Get("code"))
		if err == nil && code != http.StatusOK {
			http.Redirect(w, r, target.URL, code)
		}
	}))
	t.Cleanup(redirecting.Close)
	return redirecting.URL, first, second
}

func TestUINotificationDecisionNeverFollowsARedirect(t *testing.T) {
	e, _ := startMultiUserEnv(t)
	source := workerSource(t, e)
	redirecting, first, second := redirectingServer(t)
	page := newPage(t, e, playwright.BrowserNewContextOptions{BypassCSP: playwright.Bool(true)})
	gotoPath(t, page, "/login")
	for action, done := range map[string]string{approveAction: approvedTitle, denyAction: deniedTitle} {
		verb := strings.ToUpper(action[:1]) + action[1:]
		for _, code := range []int{200, 302, 303, 307, 308} {
			first.Store(0)
			second.Store(0)
			got, err := page.Evaluate(clickWithRealFetch, map[string]any{"source": source,
				"action": action, "url": fmt.Sprintf("%s/?code=%d", redirecting, code)})
			must(t, err)
			want := verb + ": no clear answer"
			if code == http.StatusOK {
				want = done
			}
			if got != want || first.Load() != 1 || second.Load() != 0 {
				t.Errorf("%s, %d: %v after %d and %d requests, want %s after 1 and 0",
					action, code, got, first.Load(), second.Load(), want)
			}
		}
	}
}
