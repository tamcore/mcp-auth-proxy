package upstream

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
)

func TestLostSessionLogNamesReasonAndError(t *testing.T) {
	for _, jsonBody := range []bool{false, true} {
		assertReconnectLog(t, jsonBody)
	}
}

// assertReconnectLog drops the session between two calls, either by an
// upstream restart (plain 404) or by a JSON-RPC error with HTTP 404 on ping.
func assertReconnectLog(t *testing.T, jsonBody bool) {
	t.Helper()
	ctx := context.Background()
	r := &restartable{unstall: make(chan struct{})}
	r.restart()
	ts := httptest.NewServer(r)
	t.Cleanup(ts.Close)
	t.Cleanup(func() { close(r.unstall) })
	var buf bytes.Buffer
	u := NewFromConfig(config.UpstreamConfig{Name: "up", URL: ts.URL}, nil, ts.Client(),
		slog.New(slog.NewJSONHandler(&buf, nil)))
	t.Cleanup(func() { _ = u.Close() })
	if _, err := u.Call(ctx, "ping", nil); err != nil {
		t.Fatalf("first call: %v", err)
	}
	if jsonBody {
		r.pingNotFound.Store(true)
	} else {
		r.restart()
	}
	if _, err := u.Call(ctx, "ping", nil); err != nil {
		t.Fatalf("call after lost session: %v", err)
	}
	for line := range bytes.Lines(buf.Bytes()) {
		var rec struct{ Msg, Reason, Error string }
		if json.Unmarshal(line, &rec) != nil || rec.Msg != "upstream session lost, reconnecting" {
			continue
		}
		if rec.Reason != ReasonClosed || rec.Error == "" {
			t.Fatalf("want reason %q and the error, got %s", ReasonClosed, line)
		}
		return
	}
	t.Fatalf("no reconnect log line in %s", buf.String())
}

// A ping that hits its own deadline is a timeout, even when a later request
// of the same ping (the SDK's cancel notice) gets a 403.
func TestPingDeadlineLogsTimeout(t *testing.T) {
	ctx := context.Background()
	r := &restartable{unstall: make(chan struct{})}
	r.restart()
	ts := httptest.NewServer(r)
	t.Cleanup(ts.Close)
	t.Cleanup(func() { close(r.unstall) })
	var buf syncBuffer
	u := NewFromConfig(config.UpstreamConfig{Name: "up", URL: ts.URL}, nil, ts.Client(),
		slog.New(slog.NewJSONHandler(&buf, nil)))
	u.pingTimeout = 200 * time.Millisecond
	t.Cleanup(func() { _ = u.Close() })
	if _, err := u.Call(ctx, "ping", nil); err != nil {
		t.Fatalf("first call: %v", err)
	}
	r.stall.Store(true)
	go func() {
		for r.stalled.Load() == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		r.status.Store(http.StatusForbidden)
	}()
	_, _ = u.Call(ctx, "ping", nil)
	for line := range bytes.Lines(buf.Bytes()) {
		var rec struct{ Msg, Reason string }
		if json.Unmarshal(line, &rec) != nil || rec.Msg != "upstream session lost, reconnecting" {
			continue
		}
		if rec.Reason != ReasonTimeout {
			t.Fatalf("want reason %q, got %s", ReasonTimeout, line)
		}
		return
	}
	t.Fatalf("no reconnect log line in %s", buf.Bytes())
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) Bytes() []byte {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.Clone(b.buf.Bytes())
}
