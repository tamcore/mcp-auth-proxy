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
	windows    []ui.ConsentWindow
	windowRefs []string
	tools      []store.ToolTarget
	patterns   []store.ToolPattern
	reachable  []upstream.Reachable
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
		if rule.Schedule != nil {
			out.addWindow(rule, applies)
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
// only information: the pattern itself is what the user agrees to. Tools with the
// same conditions are one entry.
func (s *Server) patternsOn(ctx context.Context, g *grantee) []ui.ConsentPattern {
	offered := s.offeredFor(ctx, g)
	out := make([]ui.ConsentPattern, 0, len(g.effective.patterns))
	selected := map[store.ToolPattern]int{} // where the tools with these conditions are in out
	for _, p := range g.effective.patterns {
		if !toolselect.IsPattern(p.Pattern) {
			same := store.ToolPattern{Provider: p.Provider, Server: p.Server, Conditions: p.Conditions}
			i, ok := selected[same]
			if !ok {
				i = len(out)
				selected[same] = i
				out = append(out, ui.ConsentPattern{Conditions: p.Conditions})
			}
			out[i].Matches = append(out[i].Matches, p.Server+store.NamespaceSep+p.Pattern)
			continue
		}
		tools, known := offered[p.Server]
		c := ui.ConsentPattern{Name: p.Server + store.NamespaceSep + p.Pattern, Conditions: p.Conditions, Unknown: !known}
		conditions, err := parsedConditions(p.Conditions)
		for _, t := range tools {
			if _, why := conditions.Fits(t.Schema); err == nil && why == "" && toolselect.Match(p.Pattern, t.Name) {
				c.Matches = append(c.Matches, p.Server+store.NamespaceSep+t.Name)
			}
		}
		out = append(out, c)
	}
	return out
}

func parsedConditions(text string) (toolselect.Conditions, error) {
	if text == "" {
		return nil, nil
	}
	return toolselect.ParseConditions(text)
}

// offeredFor asks the servers that have a pattern for their tools.
func (s *Server) offeredFor(ctx context.Context, g *grantee) map[string][]toolselect.Tool {
	var servers []upstream.Reachable
	for _, p := range g.effective.patterns {
		i := upstream.IndexOf(g.effective.reachable, p.Provider, p.Server)
		if i >= 0 && toolselect.IsPattern(p.Pattern) && !upstream.Reaches(servers, p.Provider, p.Server) {
			servers = append(servers, g.effective.reachable[i])
		}
	}
	if s.Offered == nil || len(servers) == 0 {
		return nil
	}
	return s.Offered(ctx, g.user, servers)
}

// A future window still belongs on the consent page. Bind the exact provider
// and scope of each entry to that window in the consent reference.
func (e *effectiveRules) addWindow(r *store.ToolRule, applies func(string, string) bool) {
	w := ui.ConsentWindow{Summary: ui.ScheduleSummary(r.Schedule)}
	ref := []string{"window", r.Schedule.ID, w.Summary}
	for _, t := range r.Tools {
		if applies(t.Provider, t.Server) {
			w.Tools = append(w.Tools, t.FullName())
			ref = append(ref, "tool", t.Provider, t.Server, t.Tool)
		}
	}
	for _, p := range r.Patterns {
		if applies(p.Provider, p.Server) {
			w.Patterns = append(w.Patterns, p.FullName())
			ref = append(ref, "pattern", p.Provider, p.Server, p.Pattern, p.Conditions)
		}
	}
	if len(w.Tools)+len(w.Patterns) > 0 {
		e.windows = append(e.windows, w)
		e.windowRefs = append(e.windowRefs, ref...)
	}
}
