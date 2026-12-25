package webui

import (
	"context"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/scrub"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// The rule editor asks this many servers at once and waits this long for them.
const (
	maxParallelTools = 8
	catalogTimeout   = 8 * time.Second
)

// reachable is a server that the user's calls reach now. provider is
// upstream.ProviderOf, empty for a server that needs a link and has none.
type reachable struct {
	config.UpstreamConfig
	provider string
}

// userServers returns the servers that the user's calls reach, once per name:
// like in the proxy, a runnable own server wins over a configured one.
func (ui *WebUI) userServers(ctx context.Context, user *store.User) ([]reachable, error) {
	own, err := ui.store.ListUserUpstreams(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	linked, err := ui.store.LinkedUpstreams(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	return resolvedServers(ui.allowedUpstreams(user.Username), own, user.Admin, linked), nil
}

func resolvedServers(configured []config.UpstreamConfig, own []*store.UserUpstream,
	admin bool, linked map[string]store.UpstreamLink) []reachable {
	out := make([]reachable, 0, len(own)+len(configured))
	for _, u := range own {
		if runnable(u, admin) {
			c := u.Config()
			out = append(out, reachable{c, c.Provider()})
		}
	}
	for _, c := range configured {
		if !slices.ContainsFunc(out, func(o reachable) bool { return o.Name == c.Name }) {
			out = append(out, reachable{c, upstream.ProviderOf(&c, linked[c.Name])})
		}
	}
	return out
}

// targetOf splits the full name of a tool that was bound to provider. It fails
// if that server or link is not the one that the user reaches by this name now.
func targetOf(servers []reachable, provider, fullName string) (store.ToolTarget, bool) {
	for i := range servers {
		if provider == "" || servers[i].provider != provider {
			continue
		}
		tool, ok := strings.CutPrefix(fullName, servers[i].Name+store.NamespaceSep)
		return store.ToolTarget{Provider: provider, Server: servers[i].Name, Tool: tool}, ok && tool != ""
	}
	return store.ToolTarget{}, false
}

// serverTools asks a server for the tools it exposes to this user. problem is
// what the user may read about a failure.
func (ui *WebUI) serverTools(ctx context.Context, user *store.User,
	c config.UpstreamConfig) (_ []mcp.Tool, problem string) {
	up := upstream.NewFromConfig(c, ui.store, nil, ui.logger).WithOwner(user.ID).Track(ui.Processes)
	if c.OwnID != "" {
		up = upstream.NewFromConfig(c, ui.store, ui.egress, ui.logger).Track(ui.Processes)
	}
	if up.OAuth() {
		if linked, err := up.Linked(ctx); err != nil || !linked {
			return nil, c.Name + " is not linked for your account."
		}
	}
	type answer struct {
		tools []mcp.Tool
		err   error
	}
	answers := make(chan answer, 1)
	go func() { // a stalled server can hold up both calls for longer than ctx
		defer func() { _ = up.Close() }()
		listed, err := up.Tools(ctx)
		answers <- answer{listed, err}
	}()
	var got answer
	select {
	case got = <-answers:
	case <-ctx.Done():
		got.err = ctx.Err()
	}
	if got.err != nil {
		ui.logger.Warn("list upstream tools", "upstream", c.Name, "user", user.Username,
			"error", scrub.Error(got.err))
		return nil, "Could not reach " + c.Name + "."
	}
	return got.tools, ""
}

// listing is what one server answered for the rule editor.
type listing struct {
	tools   []string
	problem string
}

func (ui *WebUI) toolCatalog(ctx context.Context, user *store.User, servers []reachable) []listing {
	ctx, cancel := context.WithTimeout(ctx, catalogTimeout)
	defer cancel()
	out := make([]listing, len(servers))
	slots := make(chan struct{}, maxParallelTools)
	var wg sync.WaitGroup
	for i, c := range servers {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			tools, problem := ui.serverTools(ctx, user, c.UpstreamConfig)
			out[i].problem = problem
			for _, t := range tools {
				out[i].tools = append(out[i].tools, t.Name)
			}
		})
	}
	wg.Wait()
	return out
}
