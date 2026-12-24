package upstream

import (
	"errors"
	"fmt"
	"maps"
	"slices"
	"sync"
	"syscall"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/scrub"
)

// Processes knows every stdio server that was started and not yet ended: also
// one that is still connecting, or that nobody uses any more. A nil value
// tracks nothing.
type Processes struct {
	mu      sync.Mutex
	stopped bool
	running map[*child]struct{}
}

// NewProcesses returns an empty set.
func NewProcesses() *Processes { return &Processes{running: map[*child]struct{}{}} }

func (p *Processes) add(c *child) error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.stopped {
		return ErrClosed
	}
	p.running[c] = struct{}{}
	return nil
}

func (p *Processes) remove(c *child) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.running, c)
}

// Stop starts no more servers, closes those among ups, and returns when no
// process is left. One that does not end in time is killed. The error names the
// programs that could not be confirmed as gone.
func (p *Processes) Stop(ups []*Upstream) error {
	p.mu.Lock()
	p.stopped = true
	children := slices.Collect(maps.Keys(p.running))
	p.mu.Unlock()
	for _, c := range children {
		c.revoke()
	}
	for _, u := range ups {
		if u.cfg.URL == "" {
			go func() { _ = u.Close() }() // ends its child; only the wait for that has a limit
		}
	}
	var wg sync.WaitGroup
	errs := make([]error, len(children))
	for i, c := range children {
		wg.Go(func() { errs[i] = c.wait() })
	}
	wg.Wait()
	return errors.Join(errs...)
}

// wait returns when somebody has ended the child, and kills it if that takes
// too long.
func (c *child) wait() error {
	select {
	case <-c.gone:
	case <-time.After(c.grace + outputDelay + killTime):
		_ = c.signal(syscall.SIGKILL)
		select {
		case <-c.gone:
		case <-time.After(outputDelay + killTime):
			return fmt.Errorf("upstream: %s was killed, but did not end", scrub.Command(c.cmd.Args))
		}
	}
	if c.remains {
		return fmt.Errorf("upstream: %s left a process behind", scrub.Command(c.cmd.Args))
	}
	return nil
}

// Track lets p end the processes of u. It returns u.
func (u *Upstream) Track(p *Processes) *Upstream {
	u.processes = p
	return u
}
