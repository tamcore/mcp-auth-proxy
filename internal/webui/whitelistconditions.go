package webui

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const (
	maxConditional = 200
	// maxSuggested bounds the field names that a hint lists.
	maxSuggested = 8
)

// textFields names the fields that conditions can use, the most common first.
func textFields(tools []listedTool) string {
	all, required := map[string]int{}, map[string]int{}
	for _, t := range tools {
		have, must := t.Schema.TextFields()
		for _, name := range have {
			all[name]++
		}
		for _, name := range must {
			required[name]++
		}
	}
	names := make([]string, 0, len(all))
	for name := range all {
		names = append(names, name)
	}
	slices.SortFunc(names, func(a, b string) int { return cmp.Or(all[b]-all[a], strings.Compare(a, b)) })
	parts := make([]string, 0, maxSuggested)
	for _, name := range names[:min(len(names), maxSuggested)] {
		parts = append(parts, fmt.Sprintf("%s (%d of %d, required by %d)", name, all[name], len(tools), required[name]))
	}
	return strings.Join(parts, ", ")
}

// fieldHint names the fields of the tools that p has without its conditions.
func (l *whitelist) fieldHint(p store.ToolPattern) string {
	p.Conditions = ""
	tools, _ := l.matches(p)
	if fields := textFields(tools); fields != "" {
		return " Text fields of the matching tools: " + fields + "."
	}
	return " The matching tools have no text field."
}

// sameConditions are the entries of a form for one server and one set of
// conditions.
type sameConditions struct {
	of    store.ToolPattern // without a pattern
	exact []string          // tools in the rule
	wild  []store.ToolPattern
}

func byConditions(rule *store.ToolRule, shown []store.ToolPattern) []sameConditions {
	var out []sameConditions
	for _, p := range slices.Concat(rule.Patterns, shown) {
		if p.Conditions == "" {
			continue
		}
		i := slices.IndexFunc(out, func(g sameConditions) bool { return g.of == exactly(p, "") })
		if i < 0 {
			i = len(out)
			out = append(out, sameConditions{of: exactly(p, "")})
		}
		g := &out[i]
		if !toolselect.IsPattern(p.Pattern) {
			g.exact = append(g.exact, p.Pattern)
		} else if !slices.Contains(g.wild, p) {
			g.wild = append(g.wild, p)
		}
	}
	return out
}

// conditionCards lists the entries with conditions, of the rule and those that
// the form showed.
func (l *whitelist) conditionCards(form *ruleForm) []view.RuleConditions {
	groups := byConditions(form.rule, form.shown)
	out := make([]view.RuleConditions, len(groups))
	for i, g := range groups {
		out[i] = l.conditionCard(form, g)
		if len(g.exact) > 0 || slices.ContainsFunc(out[i].Patterns, func(p view.RulePattern) bool { return p.Future }) {
			out[i].EditID = l.editID(g.of)
		}
	}
	return out
}

func (l *whitelist) conditionCard(form *ruleForm, g sameConditions) view.RuleConditions {
	card := view.RuleConditions{Server: g.of.Server, Conditions: g.of.Conditions}
	conditions, _ := toolselect.ParseConditions(g.of.Conditions) // l.sorted says that it is damaged
	seen := map[string]bool{}
	add := func(t listedTool) {
		if !seen[t.Name] {
			seen[t.Name] = true
			card.Tools = append(card.Tools, l.conditionTool(form, exactly(g.of, t.Name), t, conditions))
		}
	}
	for _, p := range g.wild {
		tools, misfits, problem := l.sorted(p)
		card.Problem = cmp.Or(card.Problem, problem)
		for _, t := range tools {
			add(t)
		}
		for _, m := range misfits {
			if !seen[m.name] {
				seen[m.name] = true
				card.Excluded = append(card.Excluded, view.RuleMisfit{Name: m.name, Why: m.why})
			}
		}
		card.Patterns = append(card.Patterns, view.RulePattern{EditID: l.editID(p),
			Value: l.formValue(form, p, tools),
			Name:  p.Server + toolselect.Sep + p.Pattern, Future: slices.Contains(form.rule.Patterns, p)})
	}
	for _, name := range g.exact {
		p := exactly(g.of, name)
		tools, misfits, problem := l.sorted(p)
		if len(tools) > 0 {
			add(tools[0])
			continue
		}
		card.Problem = cmp.Or(card.Problem, problem)
		card.Excluded = slices.DeleteFunc(card.Excluded, func(m view.RuleMisfit) bool { return m.Name == name })
		card.Tools = append(card.Tools, view.RuleTool{Value: l.formValue(form, p, nil), Name: name, Selected: true,
			Missing: true, Why: whyMissing(misfits, problem)})
	}
	for i, t := range card.Tools {
		card.Tools[i].By = matching(g.wild, card.Patterns, t)
	}
	return counted(card)
}

// matching returns the rows of the patterns that cover the tool while they are
// chosen for future tools.
func matching(patterns []store.ToolPattern, rows []view.RulePattern, t view.RuleTool) []view.RulePattern {
	var out []view.RulePattern
	for i, p := range patterns {
		if !t.Missing && toolselect.Match(p.Pattern, t.Name) {
			out = append(out, rows[i])
		}
	}
	return out
}

func whyMissing(misfits []misfit, problem string) string {
	switch {
	case problem != "":
		return "not known now"
	case len(misfits) > 0:
		return "allows nothing: " + misfits[0].why
	}
	return "not offered now"
}

func counted(card view.RuleConditions) view.RuleConditions {
	for _, t := range card.Tools {
		switch {
		case t.Missing:
		case t.Optional == "":
			card.Required++
		default:
			card.Optional++
		}
	}
	return card
}

func (l *whitelist) conditionTool(form *ruleForm, p store.ToolPattern, t listedTool,
	conditions toolselect.Conditions) view.RuleTool {
	target := store.ToolTarget{Provider: p.Provider, Server: p.Server, Tool: t.Name}
	optional, _ := conditions.Fits(t.Schema)
	out := view.RuleTool{Name: t.Name, Writes: !t.readOnly, Selected: slices.Contains(form.rule.Patterns, p),
		Optional: strings.Join(optional, ", "), Others: strings.Join(conditions.Others(t.Schema), ", "),
		AnyValue: l.value(target), IsAny: allowsAny(form.rule, target),
		Grants: l.otherGrants(form.rule.ID, target)}
	if canBeExact(p) {
		out.Value = l.formValue(form, p, []listedTool{t})
		if out.Selected {
			out.EditID = l.editID(p)
		}
	}
	return out
}

func allowsAny(rule *store.ToolRule, t store.ToolTarget) bool {
	return slices.Contains(rule.Tools, t) || coveredBy(rule.Patterns, t) != ""
}

// otherGrants returns the other rules that allow the tool with any arguments, for
// whichever clients: the user can still change the clients of the open rule.
func (l *whitelist) otherGrants(ruleID string, t store.ToolTarget) []view.RuleGrant {
	var out []view.RuleGrant
	for _, r := range l.rules {
		if r.ID == ruleID || !allowsAny(r, t) {
			continue
		}
		label := ruleName(r)
		if r.Schedule != nil {
			label += " (" + view.ScheduleSummary(r.Schedule) + ")"
		}
		if r.AllKeys {
			out = append(out, view.RuleGrant{Rule: label, Clients: "all your clients", KeyIDs: "*"})
			continue
		}
		var ids, labels []string
		for _, k := range l.keys {
			if !k.Revoked() && slices.Contains(r.KeyIDs, k.ID) {
				ids, labels = append(ids, k.ID), append(labels, k.Label+" #"+k.Ref())
			}
		}
		if len(ids) > 0 {
			out = append(out, view.RuleGrant{Rule: label, Clients: strings.Join(labels, ", "),
				KeyIDs: strings.Join(ids, " ")})
		}
	}
	return out
}

// listedConditions describes the entries of a saved rule that have conditions,
// and reports whether one belongs to a removed or replaced server.
func (l *whitelist) listedConditions(r *store.ToolRule) (out []view.RuleConditions, isStale bool) {
	for _, g := range byConditions(r, nil) {
		c := view.RuleConditions{Server: g.of.Server, Conditions: g.of.Conditions,
			Missing: !upstream.Reaches(l.servers, g.of.Provider, g.of.Server)}
		if _, err := toolselect.ParseConditions(c.Conditions); err != nil {
			c.Problem = "damaged, allows nothing"
		}
		isStale = isStale || c.Missing
		for _, name := range g.exact {
			c.Tools = append(c.Tools, view.RuleTool{Name: g.of.Server + toolselect.Sep + name})
		}
		for _, p := range g.wild {
			c.Patterns = append(c.Patterns, view.RulePattern{Name: p.Server + toolselect.Sep + p.Pattern, Future: true})
		}
		out = append(out, c)
	}
	return out, isStale
}
