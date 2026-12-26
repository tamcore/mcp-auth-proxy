package webui

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// preview returns the form after the user asked for the matches of text: the
// tools that it matches now are selected, with its conditions if it has some, and
// the pattern is shown. It saves nothing, and what changed in the rest of the
// selection stays to be reviewed.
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
	p := store.ToolPattern{Provider: server.Identity, Server: server.Name, Pattern: sel.Tool,
		Conditions: sel.Conditions.String()}
	if p.Provider == "" {
		return refuse(server.Name + " is not linked for your account.")
	}
	tools, misfits, problem := l.sorted(p)
	if problem != "" {
		return refuse(problem)
	}
	switch {
	case len(tools) == 0 && len(misfits) > 0:
		return refuse(noFit(misfits) + l.fieldHint(p))
	case len(tools) == 0:
		return refuse(sel.String() + " matches no tool that the server offers now.")
	}
	out := &ruleForm{rule: selected(form.rule, p, tools), shown: form.shown, warning: form.warning, sample: form.sample,
		unseen: maps.Clone(form.unseen)}
	if toolselect.IsPattern(p.Pattern) && !slices.Contains(out.shown, p) {
		out.shown = append(slices.Clone(out.shown), p)
	}
	if why := cmp.Or(tooMany(out.shown), tooMany(out.rule.Patterns)); why != "" {
		return refuse(why)
	}
	delete(out.unseen, p) // the user asked for exactly this list
	for _, t := range tools {
		delete(out.unseen, exactly(p, t.Name))
	}
	return out
}

// exactly returns the entry for one tool with the conditions of p.
func exactly(p store.ToolPattern, tool string) store.ToolPattern {
	p.Pattern = tool
	return p
}

// selected returns the rule with these tools of p as well: with any arguments,
// or with the conditions of p.
func selected(rule *store.ToolRule, p store.ToolPattern, tools []listedTool) *store.ToolRule {
	out := *rule
	out.Tools, out.Patterns = slices.Clone(rule.Tools), slices.Clone(rule.Patterns)
	for _, t := range tools {
		if p.Conditions == "" {
			target := store.ToolTarget{Provider: p.Provider, Server: p.Server, Tool: t.Name}
			if !slices.Contains(out.Tools, target) {
				out.Tools = append(out.Tools, target)
			}
			continue
		}
		if one := exactly(p, t.Name); canBeExact(one) && !slices.Contains(out.Patterns, one) {
			out.Patterns = append(out.Patterns, one)
		}
	}
	return &out
}

// canBeExact reports whether an entry for one tool can be told from a pattern.
func canBeExact(p store.ToolPattern) bool {
	sel, err := toolselect.Parse(p.FullName(), []string{p.Server})
	return err == nil && sel.Tool == p.Pattern && !toolselect.IsPattern(p.Pattern)
}

// noFit says why the conditions fit none of the tools.
func noFit(misfits []misfit) string {
	first := misfits[0]
	text := "no matching tool fits the conditions: " + first.name + " does not, because " + first.why
	if more := len(misfits) - 1; more > 0 {
		text += fmt.Sprintf("; %d more do not fit either", more)
	}
	return text + "."
}

func upperFirst(s string) string { return strings.ToUpper(s[:1]) + s[1:] }

// patternRows lists the patterns without conditions, of the rule and those that
// the form showed.
func (l *whitelist) patternRows(form *ruleForm) []view.RulePattern {
	var out []view.RulePattern
	row := func(p store.ToolPattern, future bool) {
		tools, problem := l.matches(p)
		v := view.RulePattern{Value: l.formValue(form, p, tools), Name: p.FullName(), EditID: l.editID(p),
			Problem: problem, Future: future,
			Missing: !upstream.Reaches(l.servers, p.Provider, p.Server), Fields: textFields(tools)}
		for _, t := range tools {
			target := store.ToolTarget{Provider: p.Provider, Server: p.Server, Tool: t.Name}
			v.Matches = append(v.Matches, view.RuleTool{Value: l.value(target), Name: target.FullName(), Writes: !t.readOnly})
		}
		out = append(out, v)
	}
	for _, p := range form.rule.Patterns {
		if p.Conditions == "" {
			row(p, true)
		}
	}
	for _, p := range form.shown {
		if p.Conditions == "" && !slices.Contains(form.rule.Patterns, p) {
			row(p, false)
		}
	}
	return out
}

// formValue is the value of p for a form that shows these matches, or the old
// one while its matches wait for a review.
func (l *whitelist) formValue(form *ruleForm, p store.ToolPattern, tools []listedTool) string {
	if old, ok := form.unseen[p]; ok {
		return old
	}
	return l.patternValue(p, tools)
}
