package webui

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

func TestDeliveryText(t *testing.T) {
	both := []string{"ntfy", "1 device"}
	for want, d := range map[string]gate.Delivery{
		"No notifications are set up, so the code is only here.":                 {},
		"Notification handed over to ntfy and 1 device.":                         {Sent: both},
		"The notification failed (ntfy and 1 device), so the code is only here.": {Failed: both},
		"Notification handed over to 1 device, but not to ntfy.":                 {Sent: both[1:], Failed: both[:1]},
	} {
		if got := deliveryText(d, true); got != want {
			t.Errorf("%+v: %q, want %q", d, got, want)
		}
	}
	if got := deliveryText(gate.Delivery{}, false); got != "The notification is not confirmed yet." {
		t.Errorf("unknown: %q", got)
	}
}

func TestChannelWarningFollowsNtfyAndDevices(t *testing.T) {
	const (
		noChannel   = "No notifications are set up"
		onlyDevices = "No ntfy target set. Codes for your keys go to your devices"
	)
	for name, tc := range map[string]struct{ ntfy, device bool }{
		"neither": {}, "ntfy": {ntfy: true}, "device": {device: true}, "ntfy and a device": {ntfy: true, device: true},
	} {
		st, ts, _, ui := newTestWebUI(t)
		ui.Devices = &fakeDevices{}
		user := seedUser(t, st, testAlice, linkPw)
		if tc.ntfy {
			target := &store.UserNotify{UserID: user.ID, URL: "https://n", Topic: "t"}
			if err := st.SaveUserNotify(t.Context(), target); err != nil {
				t.Fatal(err)
			}
		}
		if tc.device {
			if err := st.SavePushSubscription(t.Context(), &store.PushSubscription{ID: "ps_1", UserID: user.ID,
				Endpoint: "https://push.example/1", Label: "d", CreatedAt: time.Now()}); err != nil {
				t.Fatal(err)
			}
		}
		cookie := login(t, ts, testAlice, linkPw)
		if got := strings.Contains(portalBody(t, ts, cookie), noChannel); got != (!tc.ntfy && !tc.device) {
			t.Errorf("%s: warning on the portal: %v", name, got)
		}
		_, settings := settingsBody(t, ts, cookie)
		if got := strings.Contains(settings, noChannel); got != (!tc.ntfy && !tc.device) {
			t.Errorf("%s: warning in the settings: %v", name, got)
		}
		if got := strings.Contains(settings, onlyDevices); got != (tc.device && !tc.ntfy) {
			t.Errorf("%s: hint about the devices: %v", name, got)
		}
	}
}

// heldNotifier reports its delivery only after release.
type heldNotifier struct {
	started, release chan struct{}
	delivery         gate.Delivery
}

func (n heldNotifier) Notify(context.Context, *store.Challenge, string) (gate.Delivery, error) {
	close(n.started)
	<-n.release
	return n.delivery, nil
}

func pendingAnswer(t *testing.T, ts *httptest.Server, cookie *http.Cookie) (ids []string, rev string) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL+"/portal/pending", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.AddCookie(cookie)
	resp, err := noRedirectClient().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	var answer struct {
		IDs []string `json:"ids"`
		Rev string   `json:"rev"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&answer); err != nil {
		t.Fatal(err)
	}
	return answer.IDs, answer.Rev
}

const testWait = 10 * time.Second

// await waits until the notifier is called, and fails at once if the call ended
// without it.
func await(t *testing.T, started <-chan struct{}, done <-chan error) {
	t.Helper()
	if err := startedOrEnded(started, done, testWait); err != nil {
		t.Fatal(err)
	}
}

func startedOrEnded(started <-chan struct{}, done <-chan error, wait time.Duration) error {
	select {
	case <-started:
		return nil
	case err := <-done:
		if err != nil {
			return errors.New("the call failed before its notification")
		}
		return errors.New("the call ended without a notification")
	case <-time.After(wait):
		return errors.New("the notification does not start")
	}
}

func TestWaitForTheNotifierGivesUp(t *testing.T) {
	ended := make(chan error, 1)
	ended <- errors.New("SENTINEL")
	start := time.Now()
	early := startedOrEnded(nil, ended, testWait)
	late := startedOrEnded(nil, nil, time.Millisecond)
	if early == nil || late == nil || strings.Contains(early.Error(), "SENTINEL") || time.Since(start) > testWait/2 {
		t.Errorf("early %v, late %v after %v", early, late, time.Since(start))
	}
}

const restartKey = "k_restart"

// openRequestBeforeRestart leaves an open request of alice in dir and returns
// its ID and code.
func openRequestBeforeRestart(t *testing.T, dir string, hasTarget bool, d gate.Delivery) (id, code string) {
	t.Helper()
	st, ts, g, _ := newTestWebUIIn(t, dir)
	user := seedUser(t, st, testAlice, linkPw)
	if hasTarget {
		target := &store.UserNotify{UserID: user.ID, URL: "https://n", Topic: "t"}
		if err := st.SaveUserNotify(t.Context(), target); err != nil {
			t.Fatal(err)
		}
	}
	key := &store.Key{ID: restartKey, Kind: store.KeyKindStatic, Label: "l", SecretHash: "h",
		Upstreams: []string{testEcho}, CreatedAt: time.Now().UTC(), UserID: &user.ID}
	if err := st.CreateKey(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	n := heldNotifier{make(chan struct{}), make(chan struct{}), d}
	close(n.release)
	g.SetNotifier(n)
	if _, err := g.Block(t.Context(), key, echoTool()); err != nil {
		t.Fatal(err)
	}
	ids, _ := pendingAnswer(t, ts, login(t, ts, testAlice, linkPw))
	code, known := g.PendingCode(ids[0])
	if !known {
		t.Fatal("the open request has no code")
	}
	ts.Close()
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return ids[0], code
}

// TestRestartLeavesTheDecisionButNoCode opens the stored request with a new
// gate, with and without a push target.
func TestRestartLeavesTheDecisionButNoCode(t *testing.T) {
	failed := gate.Delivery{Failed: []string{"other"}}
	for name, tc := range map[string]struct {
		target   bool
		delivery gate.Delivery
		approve  bool
	}{
		"no target":   {false, gate.Delivery{}, true},
		"failed send": {true, failed, false},
	} {
		dir := t.TempDir()
		id, code := openRequestBeforeRestart(t, dir, tc.target, tc.delivery)
		st, ts, g, _ := newTestWebUIIn(t, dir)
		cookie := login(t, ts, testAlice, linkPw)
		again, rev := pendingAnswer(t, ts, cookie)
		if !slices.Equal(again, []string{id}) {
			t.Fatalf("%s: open requests %v", name, again)
		}
		decide, link := g.Deny, g.DenyURL(id)
		if tc.approve {
			decide, link = func(ctx context.Context, id, sig string) error {
				_, err := g.Approve(ctx, id, sig)
				return err
			}, g.ApproveURL(id)
		}
		_, sig, _ := strings.Cut(link, "sig=")
		body := portalBody(t, ts, cookie)
		for what, tc := range map[string]struct {
			text string
			want bool
		}{
			"the revision":        {`data-rev="` + rev + `"`, true},
			"the note":            {`data-testid="code-unavailable"`, true},
			"the decision button": {sig, true},
			"a delivery":          {"pending-delivery", false},
			"the code":            {code, false},
			"the warning on top":  {"No notifications are set up", !tc.target},
		} {
			if strings.Contains(body, tc.text) != tc.want {
				t.Errorf("%s: the page shows %s: %v", name, what, !tc.want)
			}
		}
		if err := decide(t.Context(), id, sig); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		if _, err := st.SessionFor(t.Context(), restartKey, echoScope(), time.Now().UTC()); (err == nil) != tc.approve {
			t.Errorf("%s: session after the decision: %v", name, err)
		}
	}
}

func TestPendingRevisionFollowsTheDelivery(t *testing.T) {
	st, ts, g := newTestUIGate(t)
	user := seedUser(t, st, testAlice, linkPw)
	key := &store.Key{ID: "key_delivery", Kind: store.KeyKindStatic, Label: "l", SecretHash: "h",
		Upstreams: []string{testEcho}, CreatedAt: time.Now().UTC(), UserID: &user.ID}
	if err := st.CreateKey(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	cookie := login(t, ts, testAlice, linkPw)
	_, empty := pendingAnswer(t, ts, cookie)
	n := heldNotifier{make(chan struct{}), make(chan struct{}),
		gate.Delivery{Sent: []string{"1 device"}, Failed: []string{"other"}}}
	g.SetNotifier(n)
	release := sync.OnceFunc(func() { close(n.release) })
	t.Cleanup(release)
	done := make(chan error, 1)
	go func() {
		_, err := g.Block(t.Context(), key, echoTool())
		done <- err
	}()
	await(t, n.started, done)
	wantOnPage := func(rev, text string) {
		t.Helper()
		if body := portalBody(t, ts, cookie); !strings.Contains(body, `data-rev="`+rev+`"`) || !strings.Contains(body, text) {
			t.Errorf("the page has another revision, or does not say %q", text)
		}
	}
	waiting, before := pendingAnswer(t, ts, cookie)
	wantOnPage(before, "The notification is not confirmed yet.")
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(testWait):
		t.Fatal("the call does not end after its notification")
	}
	sent, after := pendingAnswer(t, ts, cookie)
	wantOnPage(after, "Notification handed over to 1 device, but not to other.")
	if len(waiting) != 1 || !slices.Equal(waiting, sent) || empty == before || before == after {
		t.Errorf("requests %v then %v, revisions %q, %q, %q", waiting, sent, empty, before, after)
	}
}
