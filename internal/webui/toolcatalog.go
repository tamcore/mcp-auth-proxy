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
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// The rule editor asks this many servers at once and waits this long for them.
const (
	maxParallelTools = 8
	catalogTimeout   = 8 * time.Second
)

// userServers returns the servers that the user's calls reach.
func (ui *WebUI) userServers(ctx context.Context, user *store.User) ([]upstream.Reachable, error) {
	return upstream.ReachableBy(ctx, ui.store, user, ui.cfg.Upstreams)
}

// targetOf splits the full name of a tool that was bound to provider. It fails
// if that server or link is not the one that the user reaches by this name now.
func targetOf(servers []upstream.Reachable, provider, fullName string) (store.ToolTarget, bool) {
	for i := range servers {
		if provider == "" || servers[i].Identity != provider {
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
	tools   []listedTool
	problem string
}

// listedTool is a tool that a server offers. readOnly is the server's claim.
type listedTool struct {
	toolselect.Tool
	readOnly bool
}

func (l *listing) offers(tool string) bool {
	return slices.ContainsFunc(l.tools, func(t listedTool) bool { return t.Name == tool })
}

// Offered asks servers of the user at the same time for their tools. A server
// that did not answer in time is missing in the result.
func (ui *WebUI) Offered(ctx context.Context, user *store.User,
	servers []upstream.Reachable) map[string][]toolselect.Tool {
	out := map[string][]toolselect.Tool{}
	for i, answer := range ui.toolCatalog(ctx, user, servers) {
		if answer.problem != "" {
			continue
		}
		tools := make([]toolselect.Tool, len(answer.tools))
		for j, t := range answer.tools {
			tools[j] = t.Tool
		}
		out[servers[i].Name] = tools
	}
	return out
}

func (ui *WebUI) toolCatalog(ctx context.Context, user *store.User, servers []upstream.Reachable) []listing {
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
				out[i].tools = append(out[i].tools, listedTool{
					Name: t.Name, Schema: toolselect.ReadSchema(t.InputSchema),
					readOnly: t.Annotations != nil && t.Annotations.ReadOnlyHint})
			}
		})
	}
	wg.Wait()
	return out
}
