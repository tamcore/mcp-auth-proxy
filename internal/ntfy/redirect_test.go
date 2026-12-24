package ntfy

import (
	"bytes"
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/webpush"
)

// redirecting answers everything with a redirect to a page that says yes to
// everything, like a login page in front of a server that was moved.
func redirecting(t *testing.T, status int) (address string, asked, loginPage *atomic.Int32) {
	t.Helper()
	asked, loginPage = new(atomic.Int32), new(atomic.Int32)
	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		loginPage.Add(1)
		_, _ = w.Write([]byte(`{"healthy":true}`))
	}))
	t.Cleanup(login.Close)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.Redirect(w, r, login.URL, status)
	}))
	t.Cleanup(ts.Close)
	return ts.URL, asked, loginPage
}

func TestRedirectedNotificationIsNotDelivered(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		address, asked, loginPage := redirecting(t, status)
		n, ch := newChannelsNotifier(t, address, nil)
		saveDevice(t, n.store, 0)
		if _, err := n.store.DB().ExecContext(t.Context(), `UPDATE push_subscriptions SET endpoint = ?`,
			address+"/device"); err != nil {
			t.Fatal(err)
		}
		var logs bytes.Buffer
		n.logger = slog.New(slog.NewJSONHandler(&logs, nil))
		keys, err := webpush.EnsureKeys(filepath.Join(t.TempDir()))
		if err != nil {
			t.Fatal(err)
		}
		n.WithDevices(webpush.New(n.store, nil, keys, "https://proxy.example", n.logger))
		d, err := n.Notify(context.Background(), ch, "k")
		if err == nil || len(d.Sent) != 0 || !slices.Equal(d.Failed, []string{channelNtfy, oneDevice}) {
			t.Errorf("%d: sent %q, failed %q, %v", status, d.Sent, d.Failed, err)
		}
		if asked.Load() != 2 || loginPage.Load() != 0 {
			t.Errorf("%d: %d messages, and %d requests to the other page", status, asked.Load(), loginPage.Load())
		}
		for _, want := range []string{"ntfy publish rejected", "web push failed"} {
			if !strings.Contains(logs.String(), want) || !strings.Contains(logs.String(), strconv.Itoa(status)) {
				t.Errorf("%d: the log does not say %q with the status: %s", status, want, logs.String())
			}
		}
	}
}

func TestRedirectingTargetIsNotSaved(t *testing.T) {
	address, _, loginPage := redirecting(t, http.StatusFound)
	for name, client := range map[string]*http.Client{"default": nil, "own": {}} {
		_, err := Validate(t.Context(), client, address, "t", "")
		if err == nil || !strings.Contains(err.Error(), "it answered 302 Found") || loginPage.Load() != 0 {
			t.Errorf("%s client: %v, %d requests to the other page", name, err, loginPage.Load())
		}
	}
}
