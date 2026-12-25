package oauthserver

import (
	"context"
	"slices"
	"strings"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	"github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// grantee is who gets the new key, for which servers, and what the key can call
// at once. user is nil only if the server runs without accounts.
type grantee struct {
	user      *store.User
	servers   []string
	effective effectiveRules
}

// effectiveRules is what the rules for all clients of a user cover for a new
// key now, sorted and each entry once.
type effectiveRules struct {
	tools     []store.ToolTarget
	patterns  []store.ToolPattern
	reachable []upstream.Reachable
}

func (e *effectiveRules) toolNames() []string {
	names := make([]string, len(e.tools))
	for i, t := range e.tools {
		names[i] = t.FullName()
	}
	return names
}

// allowedByRules returns what a new key with these servers can call without a
// code. Like the gate, it ignores what a rule has for another server or link.
func (s *Server) allowedByRules(ctx context.Context, user *store.User, servers []string) (*effectiveRules, error) {
	rules, err := s.store.ListToolRules(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	reachable, err := upstream.ReachableBy(ctx, s.store, user, s.cfg.Upstreams)
	if err != nil {
		return nil, err
	}
	applies := func(provider, server string) bool {
		return slices.Contains(servers, server) && upstream.Reaches(reachable, provider, server)
	}
	out := &effectiveRules{reachable: reachable}
	for _, rule := range rules {
		if !rule.AllKeys {
			continue
		}
		for _, t := range rule.Tools {
			if applies(t.Provider, t.Server) {
				out.tools = append(out.tools, t)
			}
		}
		for _, p := range rule.Patterns {
			if applies(p.Provider, p.Server) {
				out.patterns = append(out.patterns, p)
			}
		}
	}
	out.tools, out.patterns = sortedOnce(out.tools), sortedOnce(out.patterns)
	return out, nil
}

func sortedOnce[T interface {
	comparable
	FullName() string
}](list []T) []T {
	slices.SortFunc(list, func(a, b T) int { return strings.Compare(a.FullName(), b.FullName()) })
	return slices.Compact(list)
}

// patternsOn describes the patterns with the tools that they match now. That is
// only information: the pattern itself is what the user agrees to.
func (s *Server) patternsOn(ctx context.Context, g *grantee) []ui.ConsentPattern {
	var servers []upstream.Reachable
	for _, p := range g.effective.patterns {
		i := upstream.IndexOf(g.effective.reachable, p.Provider, p.Server)
		if i >= 0 && !upstream.Reaches(servers, p.Provider, p.Server) {
			servers = append(servers, g.effective.reachable[i])
		}
	}
	var offered map[string][]string
	if s.ToolNames != nil && len(servers) > 0 {
		offered = s.ToolNames(ctx, g.user, servers)
	}
	out := make([]ui.ConsentPattern, 0, len(g.effective.patterns))
	for _, p := range g.effective.patterns {
		names, known := offered[p.Server]
		c := ui.ConsentPattern{Name: p.FullName(), Unknown: !known}
		for _, name := range names {
			if toolselect.Match(p.Pattern, name) {
				c.Matches = append(c.Matches, p.Server+store.NamespaceSep+name)
			}
		}
		out = append(out, c)
	}
	return out
}
