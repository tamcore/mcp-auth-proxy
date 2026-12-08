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
	toolGens  map[string]uint64
	// retryAt is set for a build with a failed upstream; it is rebuilt after.
	retryAt time.Time
}

// rebuildAfter spaces out retries of a failed upstream, so it is not asked
// again on every request.
const rebuildAfter = 30 * time.Second

// ServerFor returns the cached per-key MCP server, building it on first use.
func (p *Proxy) ServerFor(ctx context.Context, key *store.Key) (*mcp.Server, error) {
	sig := strings.Join(key.Upstreams, "\x00")
	p.mu.Lock()
	c, ok := p.servers[key.ID]
	p.mu.Unlock()
	if ok && c.upstreams == sig && (c.retryAt.IsZero() || time.Now().Before(c.retryAt)) && p.toolsCurrent(ctx, key, c) {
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

// toolsCurrent reports whether every upstream still has the tool list the
// cached server was built from (a reconnect may bring a new one).
func (p *Proxy) toolsCurrent(ctx context.Context, key *store.Key, c cachedServer) bool {
	for name, gen := range c.toolGens {
		u, err := p.resolveUpstream(ctx, key, name)
		if err != nil || u.Generation() != gen {
			return false
		}
	}
	return true
}

// build assembles the key's server. A failing upstream only drops its own
// tools; the result is then incomplete and rebuilt after rebuildAfter.
func (p *Proxy) build(ctx context.Context, key *store.Key) (*mcp.Server, map[string]uint64, bool) {
	srv := mcp.NewServer(version.Implementation(), nil)
	p.addAuthTool(srv, key)
	gens := map[string]uint64{}
	complete := true
	for _, name := range key.Upstreams {
		gen, err := p.addUpstreamTools(ctx, srv, key, name)
		if err != nil {
			p.logger.Warn("upstream unavailable for key", "key", key.ID, "upstream", name, "error", err)
			complete = false
			continue
		}
		gens[name] = gen
	}
	return srv, gens, complete
}

func (p *Proxy) addUpstreamTools(ctx context.Context, srv *mcp.Server, key *store.Key, name string) (uint64, error) {
	var tools []mcp.Tool
	var gen uint64
	err := p.useUpstream(ctx, key, name, func(u *upstream.Upstream) (err error) {
		tools, gen, err = u.ToolSet(ctx)
		return err
	})
	if errors.Is(err, upstream.ErrNoToken) {
		return 0, fmt.Errorf("mcpserver: upstream %s is not linked for this user; link it in the web portal: %w", name, err)
	}
	if err != nil {
		return 0, fmt.Errorf("mcpserver: upstream %s: %w", name, err)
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
	return gen, nil
}
