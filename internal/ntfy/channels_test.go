package ntfy

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/webpush"
)

type pusherFunc func(ctx context.Context) (webpush.Report, error)

func (f pusherFunc) Push(ctx context.Context, _ string, _ webpush.Payload) (webpush.Report, error) {
	return f(ctx)
}

// newChannelsNotifier has one user whose ntfy target is server, "" for none.
func newChannelsNotifier(t *testing.T, server string, devices pusherFunc) (*UserNotifier, *store.Challenge) {
	t.Helper()
	st, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "proxy.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	now, uid := time.Now().UTC(), "u_1"
	if err := st.CreateUser(t.Context(), &store.User{ID: uid, Username: "u", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	key := &store.Key{ID: "k_1", Kind: store.KeyKindStatic, Label: "k", SecretHash: "h", Upstreams: []string{},
		CreatedAt: now, UserID: &uid}
	if err := st.CreateKey(t.Context(), key); err != nil {
		t.Fatal(err)
	}
	if server != "" {
		if err := st.SaveUserNotify(t.Context(), &store.UserNotify{UserID: uid, URL: server, Topic: "t"}); err != nil {
			t.Fatal(err)
		}
	}
	link := func(id string) string { return "http://p/" + id }
	ch := &store.Challenge{ID: "c1", KeyID: key.ID, ToolName: "t", PendingOTP: "12345", ExpiresAt: now.Add(time.Minute)}
	return NewUserNotifier(st, nil, nil, link, link).WithDevices(devices), ch
}

func TestSlowDevicesDoNotDelayNtfy(t *testing.T) {
	published := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { close(published) }))
	t.Cleanup(ts.Close)
	n, ch := newChannelsNotifier(t, ts.URL, func(ctx context.Context) (webpush.Report, error) {
		select { // the push service hangs; ntfy must get the message meanwhile
		case <-published:
		case <-time.After(10 * time.Second):
			t.Error("ntfy waited for the devices")
		}
		<-ctx.Done()
		return webpush.Report{}, ctx.Err()
	})
	n.timeout = 500 * time.Millisecond
	if _, err := n.Notify(t.Context(), ch, "k"); err != nil {
		t.Fatalf("ntfy took the message: %v", err)
	}
}

func TestSlowNtfyIsBounded(t *testing.T) {
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(ts.Close)
	t.Cleanup(func() { close(release) })
	n, ch := newChannelsNotifier(t, ts.URL, func(context.Context) (webpush.Report, error) { return webpush.Report{}, nil })
	n.timeout = 50 * time.Millisecond
	if _, err := n.Notify(t.Context(), ch, "k"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want the shared deadline, got %v", err)
	}
}

const channelNtfy, oneDevice = "ntfy", "1 device"

func TestDeliveryNamesEachChannel(t *testing.T) {
	statusServer := func(status int) string {
		ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(status) }))
		t.Cleanup(ts.Close)
		return ts.URL
	}
	working, broken := statusServer(http.StatusOK), statusServer(http.StatusInternalServerError)
	errPush := errors.New("push failed")
	none := webpush.Report{}
	for name, tc := range map[string]struct {
		server       string
		devices      webpush.Report
		pushErr      error
		sent, failed []string
		wantErr      bool
	}{
		"ntfy only":      {working, none, nil, []string{channelNtfy}, nil, false},
		"devices only":   {"", webpush.Report{Sent: 2}, nil, []string{"2 devices"}, nil, false},
		"both":           {working, webpush.Report{Sent: 1}, nil, []string{channelNtfy, oneDevice}, nil, false},
		"nothing set up": {"", none, nil, nil, nil, true},
		"ntfy fails, a device has it": {broken, webpush.Report{Sent: 1}, nil,
			[]string{oneDevice}, []string{channelNtfy}, false},
		"devices fail, ntfy has it": {working, webpush.Report{Failed: 1}, errPush, []string{channelNtfy},
			[]string{oneDevice}, false},
		"ntfy fails, no device": {broken, none, nil, nil, []string{channelNtfy}, true},
		"devices fail, no ntfy": {"", webpush.Report{Failed: 1}, errPush, nil, []string{oneDevice}, true},
		"both fail":             {broken, webpush.Report{Failed: 1}, errPush, nil, []string{channelNtfy, oneDevice}, true},
		"one of the devices fails too": {working, webpush.Report{Sent: 1, Failed: 1}, errPush,
			[]string{channelNtfy, oneDevice}, []string{oneDevice}, false},
		"devices cannot be read": {"", none, errPush, nil, []string{"your devices"}, true},
	} {
		push := func(context.Context) (webpush.Report, error) { return tc.devices, tc.pushErr }
		n, ch := newChannelsNotifier(t, tc.server, push)
		d, err := n.Notify(t.Context(), ch, "k")
		if !slices.Equal(d.Sent, tc.sent) || !slices.Equal(d.Failed, tc.failed) || (err != nil) != tc.wantErr {
			t.Errorf("%s: sent %q, failed %q, error %v", name, d.Sent, d.Failed, err)
		}
	}
}

// TestGoneDevicesCountAsFailed uses the real sender. The store is blocked, so
// the removal of the gone devices has not happened when the result is known.
func TestGoneDevicesCountAsFailed(t *testing.T) {
	const gone404, gone410, ok = http.StatusNotFound, http.StatusGone, http.StatusCreated
	for name, tc := range map[string]struct {
		ntfy         int
		statuses     []int
		sent, failed []string
	}{
		"only a gone device":   {http.StatusForbidden, []int{gone410}, nil, []string{channelNtfy, oneDevice}},
		"only unknown devices": {http.StatusForbidden, []int{gone404, gone410}, nil, []string{channelNtfy, "2 devices"}},
		"beside a working one": {http.StatusForbidden, []int{gone404, ok}, []string{oneDevice},
			[]string{channelNtfy, oneDevice}},
		"beside ntfy": {http.StatusOK, []int{gone410}, []string{channelNtfy}, []string{oneDevice}},
	} {
		published := make(chan struct{})
		ntfy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.ntfy)
			close(published)
		}))
		t.Cleanup(ntfy.Close)
		n, ch := newChannelsNotifier(t, ntfy.URL, nil)
		sender, unblock := senderWithBlockedStore(t, n.store, tc.statuses, published)
		d, err := n.WithDevices(sender).Notify(t.Context(), ch, "k")
		if !slices.Equal(d.Sent, tc.sent) || !slices.Equal(d.Failed, tc.failed) || (err == nil) != (len(tc.sent) > 0) {
			t.Errorf("%s: sent %q, failed %q, error %v", name, d.Sent, d.Failed, err)
		}
		if text := fmt.Sprint(d, err); strings.Contains(text, "ps_") || strings.Contains(text, "push.example") {
			t.Errorf("%s: the result names a device: %s", name, text)
		}
		unblock()
		sender.Wait()
	}
}

// senderWithBlockedStore returns a sender for one device per status. After the
// last answer the store is blocked until unblock is called. The devices answer
// after published, because ntfy needs the store to load its target.
func senderWithBlockedStore(t *testing.T, st *store.Store, statuses []int,
	published <-chan struct{}) (s *webpush.Sender, unblock func()) {
	t.Helper()
	for i := range statuses {
		saveDevice(t, st, i)
	}
	var conn atomic.Pointer[sql.Conn]
	var left atomic.Int32
	left.Store(int32(len(statuses)))
	client := &http.Client{Transport: transportFunc(func(r *http.Request) (*http.Response, error) {
		i, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/"))
		if err != nil {
			return nil, err
		}
		select {
		case <-published:
		case <-r.Context().Done():
			return nil, r.Context().Err()
		}
		if left.Add(-1) == 0 {
			c, err := st.DB().Conn(context.Background())
			if err != nil {
				return nil, err
			}
			conn.Store(c)
		}
		return &http.Response{StatusCode: statuses[i], Body: http.NoBody, Header: http.Header{}}, nil
	})}
	keys, err := webpush.EnsureKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return webpush.New(st, client, keys, "https://proxy.example", nil), func() { _ = conn.Load().Close() }
}

func saveDevice(t *testing.T, st *store.Store, i int) {
	t.Helper()
	sub := &store.PushSubscription{ID: fmt.Sprintf("ps_%d", i), UserID: "u_1", Label: "d", CreatedAt: time.Now(),
		Endpoint: fmt.Sprintf("https://push.example/%d", i), P256dh: testPoint, Auth: "AAAAAAAAAAAAAAAAAAAAAA"}
	if err := st.SavePushSubscription(t.Context(), sub); err != nil {
		t.Fatal(err)
	}
}

func TestMessageNamesTheEndWithDateAndZone(t *testing.T) {
	east := time.FixedZone("UTC+14", 14*3600)
	sent := time.Date(2026, 1, 1, 13, 58, 30, 0, east) // 2025-12-31 23:58:30 UTC
	for life, want := range map[time.Duration]string{
		3 * time.Minute:  "(expires 3 min after it was sent, at 2026-01-01 00:01:30 UTC)",
		90 * time.Second: "(expires 1m30s after it was sent, at 2026-01-01 00:00:00 UTC)",
	} {
		ch := &store.Challenge{ToolName: "t", PendingOTP: "12345", CreatedAt: sent, ExpiresAt: sent.Add(life)}
		link := func(string) string { return "" }
		if m := challengeMessage(ch, "k", link, link); !strings.Contains(m.Message, want) {
			t.Errorf("the message for %v does not say %q", life, want)
		}
	}
}

// TestGoneDevicesAndABlockedStoreDoNotDelayTheAnswer uses the real sender: all
// devices are gone and the store is blocked after ntfy took the message.
func TestGoneDevicesAndABlockedStoreDoNotDelayTheAnswer(t *testing.T) {
	published := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { close(published) }))
	t.Cleanup(ts.Close)
	n, ch := newChannelsNotifier(t, ts.URL, nil)
	st := n.store
	for i := range 4 {
		saveDevice(t, st, i)
	}
	var once sync.Once
	release := func() {}
	client := &http.Client{Transport: transportFunc(func(*http.Request) (*http.Response, error) {
		<-published
		once.Do(func() {
			conn, err := st.DB().Conn(context.Background())
			if err != nil {
				t.Error(err)
				return
			}
			release = func() { _ = conn.Close() }
		})
		return &http.Response{StatusCode: http.StatusGone, Body: http.NoBody, Header: http.Header{}}, nil
	})}
	keys, err := webpush.EnsureKeys(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	sender := webpush.New(st, client, keys, "https://proxy.example", nil)
	n.WithDevices(sender)
	start := time.Now()
	_, err = n.Notify(t.Context(), ch, "k")
	if took := time.Since(start); err != nil || took > 2*time.Second {
		t.Errorf("answered after %v, %v", took, err)
	}
	release()
	sender.Wait()
	if subs, err := st.ListPushSubscriptions(t.Context(), "u_1"); err != nil || len(subs) != 0 {
		t.Errorf("%d gone devices are left, %v", len(subs), err)
	}
}

// testPoint is the generator of P-256, a valid public key.
const testPoint = "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKWT-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"

type transportFunc func(*http.Request) (*http.Response, error)

func (f transportFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
