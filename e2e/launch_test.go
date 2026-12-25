//go:build e2e

package e2e

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const (
	launchAttempts = 5
	launchTimeout  = 20 * time.Second // the race detector makes the start slower
	raceReport     = "WARNING: DATA RACE"
)

var (
	errPortTaken = errors.New("the port was taken before the proxy started")
	errRace      = errors.New("the race detector found a race in the proxy; its report is in the output above")
)

// launch starts the proxy with the rendered config and waits until it answers.
// The free port that it picks can be taken in the meantime; then it tries
// another one. stdout gets the service log of the attempt that worked.
func launch(t *testing.T, host string, stdout io.Writer, config func(base string, port int) string) *env {
	t.Helper()
	return launchOn(t, host, func() int { return freePort(t) }, stdout, config)
}

func launchOn(t *testing.T, host string, pickPort func() int, stdout io.Writer,
	config func(base string, port int) string) *env {
	t.Helper()
	for range launchAttempts {
		e, err := tryLaunch(t, host, pickPort(), stdout, config)
		if err == nil {
			return e
		}
		if !errors.Is(err, errPortTaken) {
			t.Fatal(err)
		}
		t.Log(err)
	}
	t.Fatalf("no port was free in %d attempts", launchAttempts)
	return nil
}

func tryLaunch(t *testing.T, host string, port int, stdout io.Writer,
	config func(base string, port int) string) (*env, error) {
	t.Helper()
	base := fmt.Sprintf("http://%s:%d", host, port)
	cfgPath := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(cfgPath, []byte(config(base, port)), 0o600); err != nil {
		return nil, err
	}
	log, stderr := &switchWriter{to: stdout}, &lockedBuffer{}
	cmd := exec.Command(binary, "serve", "--config", cfgPath)
	cmd.Stdout, cmd.Stderr = log, io.MultiWriter(os.Stderr, stderr)
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	e := &env{t: t, bin: binary, cfg: cfgPath, base: base, cmd: cmd, client: clientFor(port),
		exited: make(chan struct{})}
	go func() { e.exitErr = cmd.Wait(); close(e.exited) }()
	if err := waitUntilUp(e, log); err != nil {
		_ = cmd.Process.Kill()
		<-e.exited
		return nil, startError(stderr.String(), err)
	}
	log.open()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-e.exited
		if strings.Contains(stderr.String(), raceReport) {
			t.Error(errRace)
		}
	})
	return e, nil
}

// startError explains a failed start. A race must fail the test, so it counts
// more than a taken port.
func startError(stderr string, err error) error {
	switch {
	case strings.Contains(stderr, raceReport):
		return errRace
	case strings.Contains(stderr, "address already in use"):
		return errPortTaken
	}
	return err
}

// clientFor always connects to the proxy, whatever name its address has.
func clientFor(port int) *http.Client {
	transport := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", port))
	}}
	return &http.Client{Timeout: 10 * time.Second, Transport: transport}
}

// waitUntilUp returns when the proxy has answered. Another program can answer on
// the same port, so the access log of the proxy must have the request too.
func waitUntilUp(e *env, log fmt.Stringer) error {
	deadline := time.After(launchTimeout)
	probe, err := http.NewRequest(http.MethodGet, e.base+"/login", nil)
	if err != nil {
		return err
	}
	probe.Header.Set("User-Agent", "e2e-probe-"+rand.Text())
	for {
		resp, err := e.client.Do(probe)
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && strings.Contains(log.String(), probe.UserAgent()) {
				return nil
			}
		}
		select {
		case <-e.exited:
			return errors.New("the proxy ended before it was ready")
		case <-deadline:
			return errors.New("the proxy did not come up")
		case <-time.After(50 * time.Millisecond):
		}
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	return ln.Addr().(*net.TCPAddr).Port
}

// switchWriter keeps the output of an attempt back until it worked.
type switchWriter struct {
	lockedBuffer
	to     io.Writer
	isOpen bool
}

func (w *switchWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.isOpen {
		return w.to.Write(p)
	}
	return w.buf.Write(p)
}

func (w *switchWriter) open() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.isOpen = true
	_, _ = w.to.Write(w.buf.Bytes())
}

// TestLaunchTriesAnotherPort has another server that answers on the first port.
func TestLaunchTriesAnotherPort(t *testing.T) {
	var asked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { asked.Store(true) }))
	t.Cleanup(other.Close)
	taken := other.Listener.Addr().(*net.TCPAddr).Port
	state := filepath.Join(t.TempDir(), "state")
	var tried []int
	pick := func() int {
		port := taken
		if len(tried) > 0 {
			port = freePort(t)
		}
		tried = append(tried, port)
		return port
	}
	logs := &lockedBuffer{}
	e := launchOn(t, "127.0.0.1", pick, logs, func(base string, port int) string {
		return fmt.Sprintf("base_url: %s\nlisten_addr: 127.0.0.1:%d\nops_listen_addr: 127.0.0.1:0\nstate_dir: %s\n"+
			"users: [alice]\n", base, port, state)
	})
	if len(tried) < 2 || !asked.Load() || e.base != fmt.Sprintf("http://127.0.0.1:%d", tried[len(tried)-1]) {
		t.Errorf("tried %v and uses %s, the other server was asked: %t", tried, e.base, asked.Load())
	}
	if link := inviteURL(t, logs, "alice"); !strings.HasPrefix(link, e.base+"/") {
		t.Error("the invite link belongs to another attempt")
	}
	if strings.Contains(logs.String(), fmt.Sprintf(":%d", taken)) {
		t.Error("the log has output of the failed attempt")
	}
}

func TestFailedStartWithARaceIsNoTakenPort(t *testing.T) {
	const inUse = "listen tcp: address already in use\n"
	unknown := errors.New("unknown")
	for stderr, want := range map[string]error{
		inUse: errPortTaken, raceReport + "\n" + inUse: errRace, inUse + raceReport: errRace, "": unknown,
	} {
		if got := startError(stderr, unknown); !errors.Is(got, want) {
			t.Errorf("%q gives %v, want %v", stderr, got, want)
		}
	}
}

func TestBuildFolderIsAlwaysRemoved(t *testing.T) {
	program := filepath.Join(t.TempDir(), "main.go")
	must(t, os.WriteFile(program, []byte("package main\n\nfunc main() {}\n"), 0o600))
	for name, tc := range map[string]struct {
		target    string
		run, want int
	}{
		"tests pass":  {program, 0, 0},
		"tests fail":  {program, 1, 1},
		"build fails": {program + ".missing.go", 0, 1},
	} {
		temp, ran := t.TempDir(), false
		t.Setenv("TMPDIR", temp)
		code := withBinary(tc.target, func(path string) int {
			_, err := os.Stat(path)
			ran = err == nil
			return tc.run
		})
		left, err := os.ReadDir(temp)
		if code != tc.want || ran == (name == "build fails") || err != nil || len(left) != 0 {
			t.Errorf("%s: code %d, ran %t, %d folders left, %v", name, code, ran, len(left), err)
		}
	}
}
