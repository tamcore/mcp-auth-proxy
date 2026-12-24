package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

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
	retryAt time.Time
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

// rebuildAfter spaces out retries of a failed upstream, so it is not asked
// again on every request.
const rebuildAfter = 30 * time.Second

// ServerFor returns the cached per-key MCP server, building it on first use.
func (p *Proxy) ServerFor(ctx context.Context, key *store.Key) (*mcp.Server, error) {
	sig := strings.Join(key.Upstreams, "\x00")
	p.mu.Lock()
	c, ok := p.servers[key.ID]
	p.mu.Unlock()
	if ok && c.upstreams == sig && p.reusable(ctx, key, c) {
		return c.srv, nil
	}
	c = cachedServer{upstreams: sig}
	if key.UserID != nil {
		c.userID = *key.UserID
	}
	for {
		p.mu.Lock()
		gen := p.forgets[c.userID]
		p.mu.Unlock()
		srv, gens, complete := p.build(ctx, key)
		c.srv, c.toolGens, c.retryAt = srv, gens, time.Time{}
		if !complete {
			c.retryAt = time.Now().Add(rebuildAfter)
		}
		p.mu.Lock()
		if p.forgets[c.userID] == gen {
			p.servers[key.ID] = c
			p.mu.Unlock()
			return srv, nil
		}
		// ForgetUser ran during the build; its tools may be stale.
		p.mu.Unlock()
	}
}

// reusable reports whether a cached server can be served: an incomplete one
// until its retry time (so a failing upstream is not asked again early), a
// complete one while every upstream still has the tool list it was built from.
func (p *Proxy) reusable(ctx context.Context, key *store.Key, c cachedServer) bool {
	if !c.retryAt.IsZero() {
		return time.Now().Before(c.retryAt)
	}
	for name, tg := range c.toolGens {
		u, err := p.resolveUpstream(ctx, key, name)
		if err != nil || u != tg.up || u.Generation() != tg.gen {
			return false
		}
	}
	return true
}

// build assembles the key's server. A failing upstream only drops its own
// tools; the result is then incomplete and rebuilt after rebuildAfter.
func (p *Proxy) build(ctx context.Context, key *store.Key) (*mcp.Server, map[string]toolGen, bool) {
	srv := mcp.NewServer(version.Implementation(), nil)
	p.addAuthTool(srv, key)
	gens := map[string]toolGen{}
	complete := true
	for _, name := range key.Upstreams {
		gen, err := p.addUpstreamTools(ctx, srv, key, name)
		if err != nil {
			p.logger.Warn("upstream unavailable for key", "key", key.ID, "upstream", name, "error", upstream.ScrubError(err))
			complete = false
			continue
		}
		gens[name] = gen
	}
	return srv, gens, complete
}

func (p *Proxy) addUpstreamTools(ctx context.Context, srv *mcp.Server,
	key *store.Key, name string) (toolGen, error) {
	ctx, cancel := context.WithTimeout(ctx, listTimeout)
	defer cancel()
	var tools []mcp.Tool
	var tg toolGen
	err := p.useUpstream(ctx, key, name, func(u *upstream.Upstream) (err error) {
		tg.up = u
		tools, tg.gen, err = u.ToolSet(ctx)
		return err
	})
	if errors.Is(err, upstream.ErrNoToken) {
		return toolGen{}, fmt.Errorf(
			"mcpserver: upstream %s is not linked for this user; link it in the web portal: %w", name, err)
	}
	if err != nil {
		return toolGen{}, fmt.Errorf("mcpserver: upstream %s: %w", name, err)
	}
	for _, t := range tools {
		tool := t
		srv.AddTool(&mcp.Tool{
			Name:        name + NamespaceSep + tool.Name,
			Description: tool.Description,
			InputSchema: tool.InputSchema,
		}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return p.callProxied(ctx, key, name, tool.Name, req.Params.Arguments)
		})
	}
	return tg, nil
}
