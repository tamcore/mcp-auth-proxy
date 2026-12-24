package webui

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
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
	done := make(chan error, 1)
	go func() {
		_, err := g.Block(t.Context(), key, "echo__echo")
		done <- err
	}()
	<-n.started
	wantOnPage := func(rev, text string) {
		t.Helper()
		if body := portalBody(t, ts, cookie); !strings.Contains(body, `data-rev="`+rev+`"`) || !strings.Contains(body, text) {
			t.Errorf("the page has another revision, or does not say %q", text)
		}
	}
	waiting, before := pendingAnswer(t, ts, cookie)
	wantOnPage(before, "The notification is not confirmed yet.")
	close(n.release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	sent, after := pendingAnswer(t, ts, cookie)
	wantOnPage(after, "Notification handed over to 1 device, but not to other.")
	if len(waiting) != 1 || !slices.Equal(waiting, sent) || empty == before || before == after {
		t.Errorf("requests %v then %v, revisions %q, %q, %q", waiting, sent, empty, before, after)
	}
}
