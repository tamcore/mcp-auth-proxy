package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/scrub"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
	"github.com/tamcore/mcp-auth-proxy/internal/version"
)

// cachedServer is a built per-key server, the upstream list it was built
// for, and the tool-list generation of each upstream it used; a key whose
// upstreams or their tool lists changed since is rebuilt.
type cachedServer struct {
	srv       *mcp.Server
	upstreams string
	userID    string
	toolGens  map[string]toolGen
	// retryAt is set for a build with a failed upstream; it is rebuilt after.
	retryAt  time.Time
	lastUsed time.Time
}

// toolGen identifies the tool list a server was built from: the upstream
// instance (a ForgetUser replaces it) and its generation.
type toolGen struct {
	up  *upstream.Upstream
	gen uint64
}

// listTimeout bounds one upstream's connect and tool listing during a build,
// so a stalled upstream cannot hold up the key's other tools for long.
const listTimeout = 15 * time.Second

// A build asks this many upstreams at once, so a slow one does not add to the
// wait for the others. It ends after buildTimeout, also if the owner changes
// their servers meanwhile and it starts again.
const (
	maxParallelLists = 8
	buildTimeout     = 20 * time.Second
)

// serverIdle is how long the server of an unused key stays cached. This also
// removes the servers of revoked and deleted keys.
const serverIdle = time.Hour

// rebuildAfter spaces out retries of a failed upstream, so it is not asked
// again on every request.
const rebuildAfter = 30 * time.Second

// ServerFor returns the cached per-key MCP server, building it on first use.
func (p *Proxy) ServerFor(ctx context.Context, key *store.Key) (*mcp.Server, error) {
	sig := strings.Join(key.Upstreams, "\x00")
	p.mu.Lock()
	c, ok := p.servers[key.ID]
	if ok {
		c.lastUsed = time.Now()
		p.servers[key.ID] = c
	}
	p.mu.Unlock()
	if ok && c.upstreams == sig {
		for _, tg := range c.toolGens {
			tg.up.CheckTools() // not only for a reused server: one upstream can fail for a long time
		}
		if p.reusable(ctx, key, c) {
			return c.srv, nil
		}
	}
	c = cachedServer{upstreams: sig}
	if key.UserID != nil {
		c.userID = *key.UserID
	}
	buildCtx, cancel := context.WithTimeout(ctx, p.buildTimeout) // for all attempts
	defer cancel()
	slots := make(chan struct{}, maxParallelLists) // also for all attempts
	for {
		p.mu.Lock()
		gen := p.forgets[c.userID]
		p.mu.Unlock()
		srv, gens, complete := p.build(buildCtx, key, slots)
		c.srv, c.toolGens, c.retryAt = srv, gens, time.Time{}
		if !complete {
			c.retryAt = time.Now().Add(rebuildAfter)
		}
		if ctx.Err() != nil {
			return srv, nil // the client left; the next request must ask again
		}
		p.mu.Lock()
		if p.forgets[c.userID] == gen {
			p.publishLocked(key.ID, c)
			p.mu.Unlock()
			return srv, nil
		}
		// ForgetUser ran during the build; its tools may be stale.
		p.mu.Unlock()
		if buildCtx.Err() != nil {
			return p.newServer(key), nil // no time for another attempt; the next request asks again
		}
	}
}

func (p *Proxy) publishLocked(keyID string, c cachedServer) {
	now := time.Now()
	c.lastUsed = now
	p.servers[keyID] = c
	maps.DeleteFunc(p.servers, func(_ string, c cachedServer) bool { return now.Sub(c.lastUsed) > serverIdle })
	p.reportCacheLocked()
}

func (p *Proxy) reportCacheLocked() {
	if p.metrics != nil {
		p.metrics.CachedServers(len(p.servers))
	}
}

// reusable reports whether a cached server can be served: an incomplete one
// until its retry time (so a failing upstream is not asked again early), a
// complete one while every upstream still has the tool list it was built from.
func (p *Proxy) reusable(ctx context.Context, key *store.Key, c cachedServer) bool {
	if !c.retryAt.IsZero() {
		return time.Now().Before(c.retryAt)
	}
	owner, err := p.ownerOf(ctx, key)
	if err != nil {
		return false
	}
	for name, tg := range c.toolGens {
		u, err := p.resolveFor(ctx, owner, name)
		if err != nil || u != tg.up || u.Generation() != tg.gen {
			return false
		}
	}
	return true
}

// discovered is what one upstream answered during a build.
type discovered struct {
	tools []mcp.Tool
	gen   toolGen
	err   error
}

// newServer returns a server that has only the auth tool.
func (p *Proxy) newServer(key *store.Key) *mcp.Server {
	srv := mcp.NewServer(version.Implementation(), nil)
	p.addAuthTool(srv, key)
	return srv
}

// build assembles the key's server. A failing upstream only drops its own
// tools; the result is then incomplete and rebuilt after rebuildAfter.
func (p *Proxy) build(ctx context.Context, key *store.Key,
	slots chan struct{}) (*mcp.Server, map[string]toolGen, bool) {
	srv := p.newServer(key)
	gens := map[string]toolGen{}
	complete := true
	names := uniqueNames(key.Upstreams)
	for i, d := range p.discover(ctx, key, names, slots) {
		if d.err != nil {
			p.logger.Warn("upstream unavailable for key", "key", key.ID, "upstream", names[i],
				"error", scrub.Error(d.err))
			complete = false
			continue
		}
		p.addUpstreamTools(srv, key, names[i], d.tools)
		gens[names[i]] = d.gen
	}
	return srv, gens, complete
}

func uniqueNames(names []string) []string {
	var out []string
	for _, name := range names {
		if !slices.Contains(out, name) {
			out = append(out, name)
		}
	}
	return out
}

// discover asks the upstreams at the same time and returns their answers in the
// order of the names. It also starts them in this order, one for each free slot.
func (p *Proxy) discover(ctx context.Context, key *store.Key, names []string, slots chan struct{}) []discovered {
	found := make([]discovered, len(names))
	owner, err := p.ownerOf(ctx, key)
	var wg sync.WaitGroup
	for i, name := range names {
		if err != nil {
			found[i].err = err
			continue
		}
		select {
		case slots <- struct{}{}:
			wg.Go(func() { found[i] = p.ask(ctx, owner, name, func() { <-slots }) })
		case <-ctx.Done():
			found[i].err = fmt.Errorf("mcpserver: upstream %s was not asked: %w", name, ctx.Err())
		}
	}
	wg.Wait()
	return found
}

// ask returns the tools of one upstream, or an error when its time is over. The
// SDK can take some seconds longer to tell a stalled server that a request was
// cancelled. Nobody waits for that, but it still counts for the limit: done runs
// when it is over.
func (p *Proxy) ask(ctx context.Context, owner *store.User, name string, done func()) discovered {
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	answer := make(chan discovered, 1)
	go func() {
		defer done()
		answer <- p.list(ctx, owner, name)
	}()
	select {
	case d := <-answer:
		return d
	case <-ctx.Done():
		return discovered{err: fmt.Errorf("mcpserver: upstream %s: %w", name, ctx.Err())}
	}
}

func (p *Proxy) listTools(ctx context.Context, owner *store.User, name string) (d discovered) {
	d.err = p.useFor(ctx, owner, name, func(u *upstream.Upstream) (err error) {
		d.gen.up = u
		d.tools, d.gen.gen, err = u.ToolSet(ctx)
		return err
	})
	if errors.Is(d.err, upstream.ErrNoToken) {
		d.err = fmt.Errorf(
			"mcpserver: upstream %s is not linked for this user; link it in the web portal: %w", name, d.err)
	} else if d.err != nil {
		d.err = fmt.Errorf("mcpserver: upstream %s: %w", name, d.err)
	}
	return d
}

func (p *Proxy) addUpstreamTools(srv *mcp.Server, key *store.Key, name string, tools []mcp.Tool) {
	for _, t := range tools {
		tool := t
		call := func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return p.callProxied(ctx, key, name, tool.Name, req.Params.Arguments)
		}
		srv.AddTool(namespaced(name, &tool), call)
	}
}
