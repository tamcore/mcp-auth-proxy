package ntfy

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/webpush"
)

type pusherFunc func(ctx context.Context) (int, error)

func (f pusherFunc) Push(ctx context.Context, _ string, _ webpush.Payload) (int, error) {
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
	n, ch := newChannelsNotifier(t, ts.URL, func(ctx context.Context) (int, error) {
		select { // the push service hangs; ntfy must get the message meanwhile
		case <-published:
		case <-time.After(10 * time.Second):
			t.Error("ntfy waited for the devices")
		}
		<-ctx.Done()
		return 0, ctx.Err()
	})
	n.timeout = 500 * time.Millisecond
	if err := n.Notify(t.Context(), ch, "k"); err != nil {
		t.Fatalf("ntfy took the message: %v", err)
	}
}

func TestSlowNtfyIsBounded(t *testing.T) {
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	t.Cleanup(ts.Close)
	t.Cleanup(func() { close(release) })
	n, ch := newChannelsNotifier(t, ts.URL, func(context.Context) (int, error) { return 0, nil })
	n.timeout = 50 * time.Millisecond
	if err := n.Notify(t.Context(), ch, "k"); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want the shared deadline, got %v", err)
	}
}

func TestOneWorkingChannelIsEnough(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	t.Cleanup(ts.Close)
	for name, tc := range map[string]struct {
		server  string
		reached int
		wantErr bool
	}{
		"ntfy fails, a device has it": {ts.URL, 1, false},
		"ntfy fails, no device":       {ts.URL, 0, true},
		"no ntfy, a device has it":    {"", 1, false},
		"nothing configured":          {"", 0, true},
	} {
		n, ch := newChannelsNotifier(t, tc.server, func(context.Context) (int, error) { return tc.reached, nil })
		if err := n.Notify(t.Context(), ch, "k"); (err != nil) != tc.wantErr {
			t.Errorf("%s: %v", name, err)
		}
	}
}
