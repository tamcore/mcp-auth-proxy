package upstream

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
)

const (
	childFlag  = "stdio-child"
	modeServe  = "serve"
	modeDeaf   = "deaf"
	modeBroken = "broken"
	modeMute   = "mute"

	toolPID, toolSlow = "pid", "slow"
	slowTime          = 300 * time.Millisecond
)

// TestStdioChild is not a test: it is the server that the other tests start.
func TestStdioChild(t *testing.T) {
	i := slices.Index(os.Args, childFlag)
	if i < 0 {
		t.Skip("only runs as a child process")
	}
	mode := os.Args[i+1]
	if mode == modeBroken {
		_, _ = fmt.Fprint(os.Stderr, "SENTINEL failed\n{\"error\":\"SENTINEL: connect ECONNREFUSED")
		os.Exit(3)
	}
	if mode == modeMute { // names itself, but never answers
		signal.Ignore(syscall.SIGTERM)
		_ = os.WriteFile(os.Args[i+2], []byte(strconv.Itoa(os.Getpid())), 0o600)
		select {}
	}
	srv := mcp.NewServer(&mcp.Implementation{Name: childFlag, Version: "1"}, nil)
	add := func(name string, run func() string) {
		srv.AddTool(&mcp.Tool{Name: name, InputSchema: anyObject()},
			func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
				return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: run()}}}, nil
			})
	}
	add(toolPID, func() string { return strconv.Itoa(os.Getpid()) })
	add(toolSlow, func() string { time.Sleep(slowTime); return "" })
	_ = srv.Run(context.Background(), &mcp.StdioTransport{})
	if mode == modeDeaf {
		signal.Ignore(syscall.SIGTERM)
		select {}
	}
	os.Exit(0)
}

// newStdio starts the server through a shell, as a wrapper script does.
func newStdio(t *testing.T, mode string, args ...string) (*Upstream, *syncBuffer) {
	t.Helper()
	logs := &syncBuffer{}
	command := append([]string{"/bin/sh", "-c", `"$@"; exit $?`, "sh",
		os.Args[0], "-test.run=^TestStdioChild$", childFlag, mode}, args...)
	u := NewFromConfig(config.UpstreamConfig{Name: "child", Command: command}, nil, nil,
		slog.New(slog.NewJSONHandler(logs, nil)))
	u.Track(NewProcesses()).closeTime = 200 * time.Millisecond
	t.Cleanup(func() { _ = u.Close() })
	return u, logs
}

func childPID(t *testing.T, u *Upstream) int {
	t.Helper()
	res, err := u.Call(t.Context(), toolPID, nil)
	if err != nil {
		t.Fatal(err)
	}
	pid, err := strconv.Atoi(res.Content[0].(*mcp.TextContent).Text)
	if err != nil {
		t.Fatal(err)
	}
	return pid
}

func wantGone(t *testing.T, pid int) {
	t.Helper()
	if err := syscall.Kill(pid, 0); !errors.Is(err, syscall.ESRCH) {
		t.Errorf("process %d is left behind: %v", pid, err)
	}
}

func (u *Upstream) stop(t *testing.T, ups ...*Upstream) {
	t.Helper()
	if err := u.processes.Stop(ups); err != nil {
		t.Error(err)
	}
}

// suspend stops a process and waits until it is stopped: the signal takes effect
// later, and until then the process can still answer.
func suspend(t *testing.T, pid int) {
	t.Helper()
	if err := syscall.Kill(pid, syscall.SIGSTOP); err != nil {
		t.Fatal(err)
	}
	for {
		state, err := exec.CommandContext(t.Context(), "ps", "-o", "state=", "-p", strconv.Itoa(pid)).Output()
		if err != nil {
			t.Fatalf("read the state of the process: %v", err)
		}
		if strings.HasPrefix(string(state), "T") {
			return
		}
		time.Sleep(time.Millisecond)
	}
}

func TestHungStdioServerIsReplaced(t *testing.T) {
	u, logs := newStdio(t, modeServe)
	u.pingTimeout = 200 * time.Millisecond
	pid := childPID(t, u)
	u.mu.Lock()
	hung := u.child
	u.mu.Unlock()
	suspend(t, pid)
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if _, err := u.Call(ctx, toolPID, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the hung call: %v", err)
	}
	select {
	case <-hung.gone: // the check runs in the background
	case <-time.After(10 * time.Second):
		t.Fatal("the unresponsive stdio server was not replaced")
	}
	wantGone(t, pid)
	if next := childPID(t, u); next == pid {
		t.Error("the next call used the old process")
	}
	if !strings.Contains(string(logs.Bytes()), "does not answer, replacing") {
		t.Error("the replacement is not in the log")
	}
}

func TestSlowStdioServerIsKept(t *testing.T) {
	u, _ := newStdio(t, modeServe)
	pid := childPID(t, u)
	ctx, cancel := context.WithTimeout(t.Context(), slowTime/10)
	defer cancel()
	if _, err := u.Call(ctx, toolSlow, nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("the slow call: %v", err)
	}
	sess, _, err := u.current()
	if err != nil {
		t.Fatal(err)
	}
	u.watchChild(sess) // returns after the answer, unless the call has started it already
	if next := childPID(t, u); next != pid {
		t.Errorf("process %d replaced the healthy %d", next, pid)
	}
}

func TestStopLeavesNoProcessBehind(t *testing.T) {
	for _, mode := range []string{modeServe, modeDeaf} {
		u, _ := newStdio(t, mode)
		pid := childPID(t, u)
		u.stop(t, u, &Upstream{cfg: config.UpstreamConfig{URL: "http://stdio.invalid"}})
		wantGone(t, pid)
	}
}

func TestStopWaitsForAServerThatStillConnects(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pid")
	u, _ := newStdio(t, modeMute, file)
	connected := make(chan error, 1)
	go func() { _, err := u.Tools(t.Context()); connected <- err }()
	pid := 0
	for deadline := time.Now().Add(20 * time.Second); pid == 0; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the server did not start")
		}
		if text, err := os.ReadFile(file); err == nil {
			pid, _ = strconv.Atoi(string(text))
		}
	}
	u.stop(t, u)
	wantGone(t, pid)
	if err := <-connected; err == nil {
		t.Error("the server connected")
	}
}

func TestStopWaitsForADroppedServer(t *testing.T) {
	u, _ := newStdio(t, modeDeaf)
	pid := childPID(t, u)
	sess, _, err := u.current()
	if err != nil {
		t.Fatal(err)
	}
	u.drop(sess)
	u.stop(t)
	wantGone(t, pid)
	if _, err := u.Tools(t.Context()); !errors.Is(err, ErrClosed) {
		t.Errorf("a server started after Stop: %v", err)
	}
}

// TestReservedStartCannotRunAfterStop has a child that is registered, but whose
// process has not started when the proxy stops.
func TestReservedStartCannotRunAfterStop(t *testing.T) {
	u, _ := newStdio(t, modeServe)
	c, err := u.newChild()
	if err != nil {
		t.Fatal(err)
	}
	stopped := make(chan error, 1)
	go func() { stopped <- u.processes.Stop(nil) }()
	for revoked := false; !revoked; time.Sleep(time.Millisecond) {
		c.mu.Lock()
		revoked = c.revoked
		c.mu.Unlock()
	}
	select {
	case err := <-stopped:
		t.Fatalf("Stop did not wait for the reserved start: %v", err)
	default:
	}
	if _, err := c.Connect(t.Context()); !errors.Is(err, ErrClosed) || c.cmd.Process != nil {
		t.Errorf("the process started after Stop began: %v", err)
	}
	c.end(true)
	if err := <-stopped; err != nil {
		t.Error(err)
	}
}

func TestStopReportsAChildThatIsNotEnded(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		u := NewFromConfig(config.UpstreamConfig{Name: childFlag, Command: []string{"/opt/SENTINEL/server"}}, nil, nil, nil)
		u.Track(NewProcesses())
		if _, err := u.newChild(); err != nil {
			t.Fatal(err)
		}
		err := u.processes.Stop(nil)
		if err == nil || !strings.Contains(err.Error(), "server was killed, but did not end") ||
			strings.Contains(err.Error(), "SENTINEL") {
			t.Errorf("got %v", err)
		}
	})
}

// TestOnlyAMissingGroupCountsAsGone ends a child and then stops the proxy, with
// different answers of the system to the signals.
func TestOnlyAMissingGroupCountsAsGone(t *testing.T) {
	const gone, denied = syscall.ESRCH, syscall.EPERM
	for name, tc := range map[string]struct {
		kill, probe error // nil means that the group exists
		wantErr     bool
	}{
		"nothing left":             {gone, gone, false},
		"gone after the kill":      {nil, gone, false},
		"still there":              {nil, nil, true},
		"no permission to kill":    {denied, denied, true},
		"no permission to look":    {nil, denied, true},
		"denied, but gone by then": {denied, gone, false},
	} {
		synctest.Test(t, func(t *testing.T) {
			u := NewFromConfig(config.UpstreamConfig{Name: childFlag, Command: []string{"server"}}, nil, nil, nil)
			u.Track(NewProcesses())
			c, err := u.newChild()
			if err != nil {
				t.Fatal(err)
			}
			ended := false
			c.kill = func(_ int, sig syscall.Signal) error {
				if ended { // the number can belong to another group by now
					t.Errorf("%s: signal %v after the cleanup", name, sig)
				}
				if sig == syscall.SIGKILL {
					return tc.kill
				}
				return tc.probe
			}
			c.cmd.Process, c.started = &os.Process{Pid: 1 << 30}, true
			c.end(true)
			ended = true
			err = u.processes.Stop(nil)
			if (err != nil) != tc.wantErr || (err != nil && !strings.Contains(err.Error(), "left a process behind")) {
				t.Errorf("%s: %v", name, err)
			}
		})
	}
}
