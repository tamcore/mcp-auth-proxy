package webui

import (
	"fmt"
	"slices"
	"strings"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// matches returns the tools that a pattern covers now. problem says why the
// server gave no answer.
func (l *whitelist) matches(p store.ToolPattern) (tools []listedTool, problem string) {
	tools, _, problem = l.sorted(p)
	return tools, problem
}

// misfit is a tool with a matching name that cannot meet the conditions.
type misfit struct{ name, why string }

// sorted returns the tools that a pattern covers now, and those with a matching
// name for which its conditions can never hold.
func (l *whitelist) sorted(p store.ToolPattern) (tools []listedTool, misfits []misfit, problem string) {
	i := upstream.IndexOf(l.servers, p.Provider, p.Server)
	if i < 0 {
		return nil, nil, "This server was removed or replaced, or its account or credential changed. " +
			"The pattern allows nothing."
	}
	var conditions toolselect.Conditions
	if p.Conditions != "" {
		var err error
		if conditions, err = toolselect.ParseConditions(p.Conditions); err != nil {
			return nil, nil, "The conditions are damaged and allow nothing. Remove them and enter them again."
		}
	}
	answer := l.catalog()[i]
	for _, t := range answer.tools {
		if !toolselect.Match(p.Pattern, t.Name) {
			continue
		}
		if _, why := conditions.Fits(t.Schema); why != "" {
			misfits = append(misfits, misfit{t.Name, why})
			continue
		}
		tools = append(tools, t)
	}
	return tools, misfits, answer.problem
}

// patternValue names a pattern in the form. Its second part is a keyed hash of
// all that the page showed: the exact server, the pattern and its matches. Two
// patterns with the same matches now can differ as soon as a tool is added.
func (l *whitelist) patternValue(p store.ToolPattern, shown []listedTool) string {
	names := make([]string, len(shown))
	for i, t := range shown {
		names[i] = t.Name
	}
	slices.Sort(names)
	reviewed := l.sign(fmt.Sprintf("rule-reviewed\x00%q %q %q %q %q", p.Provider, p.Server, p.Pattern,
		p.Conditions, names))
	return l.patternServer(p) + " " + reviewed[:32] + " " + p.Pattern + p.Conditions
}

func (l *whitelist) patternServer(p store.ToolPattern) string {
	return l.sign("rule-pattern\x00" + p.Provider)[:32]
}

// patternOf reads a value of the form, for a pattern of the saved rule or of a
// server that the user reaches now.
func (l *whitelist) patternOf(value string, saved []store.ToolPattern) (p store.ToolPattern, isSaved, ok bool) {
	parts := strings.SplitN(value, " ", 3)
	if len(parts) != 3 {
		return p, false, false
	}
	for _, s := range saved {
		if s.Pattern+s.Conditions == parts[2] && l.patternServer(s) == parts[0] {
			return s, true, true
		}
	}
	for i := range l.servers {
		p = store.ToolPattern{Provider: l.servers[i].Identity, Server: l.servers[i].Name}
		if p.Provider == "" || l.patternServer(p) != parts[0] {
			continue
		}
		sel, err := toolselect.Parse(p.Server+toolselect.Sep+parts[2], []string{p.Server})
		if err != nil || !toolselect.IsPattern(sel.Tool) && len(sel.Conditions) == 0 {
			return p, false, false
		}
		p.Pattern, p.Conditions = sel.Tool, sel.Conditions.String()
		return p, false, p.Pattern+p.Conditions == parts[2]
	}
	return store.ToolPattern{}, false, false
}

// coveredBy names the patterns that cover a tool with any arguments.
func coveredBy(patterns []store.ToolPattern, t store.ToolTarget) string {
	var names []string
	for _, p := range patterns {
		if p.Conditions == "" && p.Provider == t.Provider && p.Server == t.Server &&
			toolselect.Match(p.Pattern, t.Tool) {
			names = append(names, p.FullName())
		}
	}
	return strings.Join(names, ", ")
}

// chosenPatterns returns the patterns that also cover future tools, and the
// tools with conditions. A new one must match exactly the tools that the page
// showed. unseen gets the submitted values of those that do not.
func (l *whitelist) chosenPatterns(chosen []string, sub submission,
	unseen map[store.ToolPattern]string) (out []store.ToolPattern, bad *fieldError) {
	for _, value := range chosen {
		p, isSaved, ok := l.patternOf(value, sub.saved.Patterns)
		if !ok {
			bad = &fieldError{patternField, "The server of a pattern changed after you opened the form. " +
				"Add the pattern again."}
			continue
		}
		if slices.Contains(out, p) {
			continue
		}
		out = append(out, p)
		if isSaved && !sub.wider {
			continue
		}
		if why := l.notReviewed(p, value); why != "" {
			if isSaved {
				why = "More clients cannot get " + p.FullName() + " yet: " + why + widerHint
			}
			bad, unseen[p] = &fieldError{patternField, why}, value
		}
	}
	if why := tooMany(out); why != "" {
		bad = &fieldError{patternField, why}
	}
	return out, bad
}

func tooMany(patterns []store.ToolPattern) string {
	wild := 0
	for _, p := range patterns {
		if toolselect.IsPattern(p.Pattern) {
			wild++
		}
	}
	switch {
	case wild > maxPatterns:
		return "A rule can have at most 20 patterns."
	case len(patterns)-wild > maxConditional:
		return "A rule can have at most 200 tools with conditions."
	}
	return ""
}

// notReviewed says why the page that value is from did not show what p covers.
func (l *whitelist) notReviewed(p store.ToolPattern, value string) string {
	tools, problem := l.matches(p)
	switch {
	case problem != "":
		return p.FullName() + " was not saved. " + problem
	case len(tools) == 0:
		return p.FullName() + " matches no tool now."
	case l.patternValue(p, tools) != value:
		return p.FullName() + " or the tools that it matches changed. Check the new list, then save again."
	}
	return ""
}

// notOffered says why the user cannot select a tool now.
func (l *whitelist) notOffered(t store.ToolTarget) string {
	i := upstream.IndexOf(l.servers, t.Provider, t.Server)
	if i < 0 {
		return "Its server was removed or replaced, or its account or credential changed."
	}
	answer := l.catalog()[i]
	switch {
	case answer.problem != "":
		return answer.problem
	case !answer.offers(t.Tool):
		return "The server does not offer " + t.FullName() + " any more."
	}
	return ""
}

// shownPatterns returns the patterns that the submitted form had, as far as
// their servers are still there.
func (l *whitelist) shownPatterns(values []string) []store.ToolPattern {
	var out []store.ToolPattern
	for _, value := range values[:min(len(values), maxPatterns)] {
		if p, _, ok := l.patternOf(value, nil); ok && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}
