package webui

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// matches returns the tools that a pattern covers now. problem says why the
// server gave no answer.
func (l *whitelist) matches(p store.ToolPattern) (tools []listedTool, problem string) {
	i := upstream.IndexOf(l.servers, p.Provider, p.Server)
	if i < 0 {
		return nil, "This server was removed or replaced, or its account or credential changed. The pattern allows nothing."
	}
	answer := l.catalog()[i]
	for _, t := range answer.tools {
		if toolselect.Match(p.Pattern, t.name) {
			tools = append(tools, t)
		}
	}
	return tools, answer.problem
}

// patternValue names a pattern in the form. Its second part is a keyed hash of
// all that the page showed: the exact server, the pattern and its matches. Two
// patterns with the same matches now can differ as soon as a tool is added.
func (l *whitelist) patternValue(p store.ToolPattern, shown []listedTool) string {
	names := make([]string, len(shown))
	for i, t := range shown {
		names[i] = t.name
	}
	slices.Sort(names)
	reviewed := l.sign(fmt.Sprintf("rule-reviewed\x00%q %q %q %q", p.Provider, p.Server, p.Pattern, names))
	return l.patternServer(p) + " " + reviewed[:32] + " " + p.Pattern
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
		if s.Pattern == parts[2] && l.patternServer(s) == parts[0] {
			return s, true, true
		}
	}
	for i := range l.servers {
		p = store.ToolPattern{Provider: l.servers[i].Identity, Server: l.servers[i].Name, Pattern: parts[2]}
		if p.Provider != "" && l.patternServer(p) == parts[0] {
			sel, err := toolselect.Parse(p.FullName(), []string{p.Server})
			return p, false, err == nil && toolselect.IsPattern(sel.Tool)
		}
	}
	return store.ToolPattern{}, false, false
}

// coveredBy names the patterns that cover a tool.
func coveredBy(patterns []store.ToolPattern, t store.ToolTarget) string {
	var names []string
	for _, p := range patterns {
		if p.Provider == t.Provider && p.Server == t.Server && toolselect.Match(p.Pattern, t.Tool) {
			names = append(names, p.FullName())
		}
	}
	return strings.Join(names, ", ")
}

// chosenPatterns returns the patterns that also cover future tools. A new one
// must match exactly the tools that the page showed. unseen gets the submitted
// values of those that do not.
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
	if len(out) > maxPatterns {
		bad = &fieldError{patternField, "A rule can have at most 20 patterns."}
	}
	return out, bad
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

// preview returns the form after the user asked for the matches of text: the
// tools that it matches now are selected, and the pattern is shown. It saves
// nothing, and what changed in the rest of the selection stays to be reviewed.
func (l *whitelist) preview(text string, form *ruleForm) *ruleForm {
	refuse := func(why string) *ruleForm {
		out := *form
		out.text, out.invalid = text, &fieldError{newPatternField, upperFirst(why)}
		return &out
	}
	names := make([]string, len(l.servers))
	for i := range l.servers {
		names[i] = l.servers[i].Name
	}
	sel, err := toolselect.Parse(text, names)
	if err != nil {
		return refuse(err.Error() + ".")
	}
	server := l.servers[slices.Index(names, sel.Server)]
	p := store.ToolPattern{Provider: server.Identity, Server: server.Name, Pattern: sel.Tool}
	if p.Provider == "" {
		return refuse(server.Name + " is not linked for your account.")
	}
	tools, problem := l.matches(p)
	if problem != "" {
		return refuse(problem)
	}
	if len(tools) == 0 {
		return refuse(sel.String() + " matches no tool that the server offers now.")
	}
	rule, shown := *form.rule, form.shown
	rule.Tools = slices.Clone(rule.Tools)
	for _, t := range tools {
		target := store.ToolTarget{Provider: p.Provider, Server: p.Server, Tool: t.name}
		if !slices.Contains(rule.Tools, target) {
			rule.Tools = append(rule.Tools, target)
		}
	}
	if toolselect.IsPattern(p.Pattern) && !slices.Contains(shown, p) {
		if len(shown) >= maxPatterns {
			return refuse("a rule can have at most 20 patterns.")
		}
		shown = append(slices.Clone(shown), p)
	}
	unseen := maps.Clone(form.unseen)
	delete(unseen, p) // the user asked for exactly this list
	return &ruleForm{rule: &rule, shown: shown, warning: form.warning, unseen: unseen}
}

func upperFirst(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// patternRows lists the patterns of the rule and those that the form showed.
func (l *whitelist) patternRows(form *ruleForm) []view.RulePattern {
	var out []view.RulePattern
	row := func(p store.ToolPattern, future bool) {
		tools, problem := l.matches(p)
		v := view.RulePattern{Value: l.patternValue(p, tools), Name: p.FullName(), Problem: problem, Future: future,
			Missing: !upstream.Reaches(l.servers, p.Provider, p.Server)}
		if old, ok := form.unseen[p]; ok {
			v.Value = old
		}
		for _, t := range tools {
			target := store.ToolTarget{Provider: p.Provider, Server: p.Server, Tool: t.name}
			v.Matches = append(v.Matches, view.RuleTool{Value: l.value(target), Name: target.FullName(), Writes: !t.readOnly})
		}
		out = append(out, v)
	}
	for _, p := range form.rule.Patterns {
		row(p, true)
	}
	for _, p := range form.shown {
		if !slices.Contains(form.rule.Patterns, p) {
			row(p, false)
		}
	}
	return out
}
