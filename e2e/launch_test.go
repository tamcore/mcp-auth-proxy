//go:build e2e

package e2e

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const (
	launchAttempts = 5
	launchTimeout  = 20 * time.Second // the race detector makes the start slower
	raceReport     = "WARNING: DATA RACE"
)

var errPortTaken = errors.New("the port was taken before the proxy started")

// launch starts the proxy with the rendered config and waits until it answers.
// The free port that it picks can be taken in the meantime; then it tries
// another one. stdout gets the service log of the attempt that worked.
func launch(t *testing.T, host string, stdout io.Writer, config func(base string, port int) string) *env {
	t.Helper()
	for range launchAttempts {
		e, err := tryLaunch(t, host, freePort(t), stdout, config)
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
	if err := waitUntilUp(e); err != nil {
		_ = cmd.Process.Kill()
		<-e.exited
		if strings.Contains(stderr.String(), "address already in use") {
			return nil, errPortTaken
		}
		return nil, err
	}
	log.open()
	t.Cleanup(func() {
		_ = cmd.Process.Kill()
		<-e.exited
		if strings.Contains(stderr.String(), raceReport) {
			t.Error("the race detector found a race in the proxy; its report is in the output above")
		}
	})
	return e, nil
}

// clientFor always connects to the proxy, whatever name its address has.
func clientFor(port int) *http.Client {
	transport := &http.Transport{DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", port))
	}}
	return &http.Client{Timeout: 10 * time.Second, Transport: transport}
}

func waitUntilUp(e *env) error {
	deadline := time.After(launchTimeout)
	for {
		resp, err := e.client.Get(e.base + "/login")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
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

func TestLaunchTriesAnotherPort(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	must(t, err)
	t.Cleanup(func() { _ = taken.Close() })
	port := taken.Addr().(*net.TCPAddr).Port
	state := filepath.Join(t.TempDir(), "state")
	config := func(base string, port int) string {
		return fmt.Sprintf("base_url: %s\nlisten_addr: 127.0.0.1:%d\nops_listen_addr: 127.0.0.1:0\nstate_dir: %s\n"+
			"users: [alice]\n", base, port, state)
	}
	logs := &lockedBuffer{}
	if _, err := tryLaunch(t, "127.0.0.1", port, logs, config); !errors.Is(err, errPortTaken) {
		t.Fatalf("a taken port gives %v", err)
	}
	if logs.String() != "" {
		t.Error("the log has output of the failed attempt")
	}
	e := launch(t, "127.0.0.1", logs, config)
	if link := inviteURL(t, logs, "alice"); !strings.HasPrefix(link, e.base+"/") {
		t.Error("the invite link belongs to another attempt")
	}
}
