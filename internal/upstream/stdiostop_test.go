package upstream

import (
	"context"
	"log/slog"
	"os"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
)

// heldTransport connects, but its connection does not close before release.
type heldTransport struct {
	mcp.Transport
	release chan struct{}
}

type heldConn struct {
	mcp.Connection
	release chan struct{}
}

func (h heldTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	conn, err := h.Transport.Connect(ctx)
	return heldConn{conn, h.release}, err
}

func (h heldConn) Close() error {
	<-h.release
	return h.Connection.Close()
}

// startedChild registers a child as if its process ran; kill gets its signals.
func startedChild(t *testing.T, log slog.Handler, kill func(int, syscall.Signal) error) (*Upstream, *child) {
	t.Helper()
	u := NewFromConfig(config.UpstreamConfig{Name: childFlag, Command: []string{"held"}}, nil, nil, slog.New(log))
	u.Track(NewProcesses())
	c, err := u.newChild()
	if err != nil {
		t.Fatal(err)
	}
	c.kill, c.cmd.Process, c.started = kill, &os.Process{Pid: 1 << 30}, true
	return u, c
}

// TestStopReportsAServerThatDoesNotClose has a session that hangs while it
// closes, and a process that cannot be killed.
func TestStopReportsAServerThatDoesNotClose(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u, c := startedChild(t, slog.DiscardHandler, func(int, syscall.Signal) error { return syscall.EPERM })
		near, far := mcp.NewInMemoryTransports()
		impl := &mcp.Implementation{Name: childFlag, Version: "1"}
		server, err := mcp.NewServer(impl, nil).Connect(t.Context(), far, nil)
		if err != nil {
			t.Fatal(err)
		}
		release := make(chan struct{})
		sess, err := mcp.NewClient(impl, nil).Connect(t.Context(), heldTransport{near, release}, nil)
		if err != nil {
			t.Fatal(err)
		}
		u.session, u.child = sess, c
		begin := time.Now()
		err = u.processes.Stop([]*Upstream{u})
		if err == nil || !strings.Contains(err.Error(), "left a process behind") {
			t.Errorf("got %v", err)
		}
		if took := time.Since(begin); took > closeTime+2*(outputDelay+killTime) {
			t.Errorf("Stop took %v", took)
		}
		if _, tracked := u.processes.running[c]; !tracked {
			t.Error("the process that is left is not tracked any more")
		}
		close(release)
		_ = server.Wait()
	})
}

// heldLog blocks the last entry of a child until release.
type heldLog struct {
	slog.Handler
	release chan struct{}
}

func (heldLog) Enabled(context.Context, slog.Level) bool { return true }
func (h heldLog) WithAttrs([]slog.Attr) slog.Handler     { return h }
func (h heldLog) Handle(context.Context, slog.Record) error {
	<-h.release
	return nil
}

// TestNoSignalOnceTheOutcomeIsKnown stops the proxy while the cleanup of a
// child is held between its last check and its end.
func TestNoSignalOnceTheOutcomeIsKnown(t *testing.T) {
	for name, probe := range map[string]error{"gone": syscall.ESRCH, "still there": nil} {
		synctest.Test(t, func(t *testing.T) {
			var known atomic.Bool
			release := make(chan struct{})
			u, c := startedChild(t, heldLog{slog.DiscardHandler, release}, func(_ int, sig syscall.Signal) error {
				if known.Load() {
					t.Errorf("%s: signal %v after the outcome was known", name, sig)
				}
				if sig == syscall.SIGKILL {
					return nil
				}
				return probe
			})
			go c.end(true)
			time.Sleep(2 * killTime)
			synctest.Wait()
			known.Store(true)
			if err := u.processes.Stop(nil); err == nil || !strings.Contains(err.Error(), "did not end") {
				t.Errorf("%s: %v", name, err)
			}
			close(release)
			<-c.gone
		})
	}
}
