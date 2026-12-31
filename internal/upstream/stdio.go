package upstream

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"sync"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/scrub"
)

const (
	// answerTime is how long a stdio server may leave a probe unanswered after a
	// call ended without an answer. Some servers do one thing at a time.
	answerTime = 30 * time.Second
	// closeTime is how long a stdio server may take to end. The SDK asks it to
	// end within this time, but first waits for the calls that still run.
	closeTime = 15 * time.Second
	// outputDelay bounds the wait for the error output of processes that a
	// stdio server left behind.
	outputDelay = 2 * time.Second
	// killTime bounds the wait for killed processes to be gone.
	killTime = 2 * time.Second
	killPoll = 5 * time.Millisecond
)

// child is the process of a stdio server, with all processes that it starts.
type child struct {
	cmd    *exec.Cmd
	stderr *errorOutput
	logger *slog.Logger
	name   string // of the upstream
	grace  time.Duration
	owner  *Processes
	ended  sync.Once
	// gone closes when the child was ended; then remains tells whether a process
	// of it was still there.
	gone    chan struct{}
	remains bool
	kill    func(pid int, sig syscall.Signal) error

	mu      sync.Mutex // orders the start and the signals
	started bool
	revoked bool // must not start any more
}

func (u *Upstream) newChild() (*child, error) {
	c := &child{cmd: exec.Command(u.cfg.Command[0], u.cfg.Command[1:]...),
		stderr: &errorOutput{}, logger: u.logger, name: u.cfg.Name,
		grace: cmp.Or(u.closeTime, closeTime), owner: u.processes, gone: make(chan struct{}),
		kill: syscall.Kill}
	c.cmd.Stderr = c.stderr
	c.cmd.WaitDelay = outputDelay
	c.cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true} // so that kill reaches all of them
	if err := u.processes.add(c); err != nil {
		return nil, fmt.Errorf("upstream %s: %w", u.cfg.Name, err)
	}
	return c, nil
}

// Connect implements mcp.Transport. It starts the process, unless the proxy
// stops.
func (c *child) Connect(ctx context.Context) (mcp.Connection, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.revoked {
		return nil, ErrClosed
	}
	conn, err := (&mcp.CommandTransport{Command: c.cmd}).Connect(ctx)
	c.started = err == nil
	return conn, err
}

// revoke stops a child from starting, if it has not started yet.
func (c *child) revoke() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.revoked = true
}

// signal sends sig to all processes of a started child. ESRCH confirms that
// none is left; after it, the number can belong to others and gets no signal.
func (c *child) signal(sig syscall.Signal) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.started {
		return syscall.ESRCH
	}
	err := c.kill(-c.cmd.Process.Pid, sig)
	c.started = !errors.Is(err, syscall.ESRCH)
	return err
}

// retire ends all signals to a child whose cleanup is over.
func (c *child) retire() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.started = false
}

// close ends the session and leaves no process behind. c is nil for a server
// over HTTP.
func (c *child) close(sess *mcp.ClientSession) error {
	if c == nil {
		return sess.Close()
	}
	closed := make(chan error, 1)
	go func() { closed <- sess.Close() }()
	select {
	case err := <-closed:
		c.end(true)
		return err
	case <-time.After(c.grace):
	}
	_ = c.signal(syscall.SIGKILL)
	select {
	case err := <-closed:
		c.end(true)
		return err
	case <-time.After(outputDelay + killTime):
		c.end(false)
		return fmt.Errorf("upstream: the session with %s did not close", scrub.Command(c.cmd.Args))
	}
}

// end kills what is left of a child whose connection is closed, and waits
// until it is gone. A child that remains stays in the registry, so that Stop
// can report it. closed tells whether the connection is closed; only then is the
// exit status known.
func (c *child) end(closed bool) {
	if c == nil {
		return
	}
	c.ended.Do(func() {
		c.revoke()
		c.remains = !c.killAll()
		c.retire()
		status := "unknown"
		if closed && !c.remains && c.cmd.ProcessState != nil {
			status = c.cmd.ProcessState.String()
		}
		cause, lines := c.stderr.summary()
		c.logger.Info("upstream process ended", "upstream", c.name, "status", status, "cause", cause,
			"error_output_lines", lines)
		if !c.remains {
			c.owner.remove(c)
		}
		close(c.gone)
	})
}

// killAll reports whether no process of the child is left. Only ESRCH confirms
// that.
func (c *child) killAll() bool {
	err := c.signal(syscall.SIGKILL)
	for deadline := time.Now().Add(killTime); !errors.Is(err, syscall.ESRCH) && time.Now().Before(deadline); {
		time.Sleep(killPoll) // the system removes a killed process a moment later
		// As process 1 of a container, the proxy also inherits them.
		_, _ = syscall.Wait4(-c.cmd.Process.Pid, nil, syscall.WNOHANG, nil)
		err = c.signal(0)
	}
	return errors.Is(err, syscall.ESRCH)
}

// whenDone runs f in its own goroutine if ctx ends before stop is called. A
// caller that ctx.Done has woken can call stop before context.AfterFunc has
// started f; then stop starts it.
func whenDone(ctx context.Context, f func()) (stop func()) {
	prevent := context.AfterFunc(ctx, f)
	return func() {
		if prevent() && ctx.Err() != nil {
			go f()
		}
	}
}

// watchChild replaces a stdio server that does not answer any more. It runs
// after a call that ended without an answer.
func (u *Upstream) watchChild(sess *mcp.ClientSession) {
	u.mu.Lock()
	if u.session != sess || u.watched == sess {
		u.mu.Unlock()
		return
	}
	u.watched = sess
	u.mu.Unlock()
	defer func() {
		u.mu.Lock()
		u.watched = nil
		u.mu.Unlock()
	}()
	ctx, cancel := context.WithTimeout(context.Background(), cmp.Or(u.pingTimeout, answerTime))
	defer cancel()
	answered := make(chan error, 1)
	go func() { answered <- probeChild(ctx, sess) }() // can block on a full pipe
	var err error
	select {
	case err = <-answered:
	case <-ctx.Done():
		err = ctx.Err()
	}
	if _, refused := errors.AsType[*jsonrpc.Error](err); err == nil || refused {
		return
	}
	u.logger.Warn("upstream does not answer, replacing its process", "upstream", u.cfg.Name, "error", category(err, 0))
	u.drop(sess)
}

// probeChild checks that the process answers without invoking a tool.
// From 2026-07-28 the SDK rejects Ping locally. Ask for the first page
// only. freshToolPages ensures the SDK cannot answer from its TTL cache.
func probeChild(ctx context.Context, sess *mcp.ClientSession) error {
	if !sessionless(sess) {
		return sess.Ping(ctx, nil)
	}
	_, err := sess.ListTools(ctx, nil)
	return err
}
