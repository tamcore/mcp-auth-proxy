package ntfy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/tamcore/mcp-auth-proxy/internal/webpush"
)

const devicePath = "/device"

// redirecting answers everything with a redirect to a page that says yes to
// everything, like a login page in front of a server that was moved.
func redirecting(t *testing.T, status int) (address string, asked func(path string) int, loginPage *atomic.Int32) {
	t.Helper()
	var paths sync.Map
	loginPage = new(atomic.Int32)
	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		loginPage.Add(1)
		_, _ = w.Write([]byte(`{"healthy":true}`))
	}))
	t.Cleanup(login.Close)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n, _ := paths.LoadOrStore(r.URL.Path, new(atomic.Int32))
		n.(*atomic.Int32).Add(1)
		http.Redirect(w, r, login.URL, status)
	}))
	t.Cleanup(ts.Close)
	return ts.URL, func(path string) int {
		if n, ok := paths.Load(path); ok {
			return int(n.(*atomic.Int32).Load())
		}
		return 0
	}, loginPage
}

func TestRedirectedNotificationIsNotDelivered(t *testing.T) {
	for _, status := range []int{301, 302, 303, 307, 308} {
		address, asked, loginPage := redirecting(t, status)
		n, ch := newChannelsNotifier(t, address, nil)
		saveDevice(t, n.store, 0)
		if _, err := n.store.DB().ExecContext(t.Context(), `UPDATE push_subscriptions SET endpoint = ?`,
			address+devicePath); err != nil {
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
		for _, path := range []string{"/", devicePath} {
			if n := asked(path); n != 1 {
				t.Errorf("%d: %d messages to %s, want 1", status, n, path)
			}
		}
		if n := loginPage.Load(); n != 0 {
			t.Errorf("%d: %d requests to the other page", status, n)
		}
		for _, msg := range []string{"ntfy publish rejected", "web push failed"} {
			if record := logRecord(t, &logs, msg); !strings.Contains(record, strconv.Itoa(status)) {
				t.Errorf("%d: the log entry %q does not have the status: %s", status, msg, record)
			}
		}
	}
}

// logRecord returns the only entry with this message, without its time and
// address, whose digits could look like a status.
func logRecord(t *testing.T, logs *bytes.Buffer, msg string) string {
	t.Helper()
	var found []string
	for line := range bytes.Lines(logs.Bytes()) {
		var record map[string]any
		if err := json.Unmarshal(line, &record); err != nil {
			t.Fatal(err)
		}
		if record["msg"] == msg {
			found = append(found, fmt.Sprintf("status %v, error %v", record["status"], record["error"]))
		}
	}
	if len(found) != 1 {
		t.Fatalf("%d log entries %q, want 1", len(found), msg)
	}
	return found[0]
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
