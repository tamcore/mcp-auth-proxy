package webui

import (
	"cmp"
	"net/url"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// submission is what the choices of a form are checked against. saved is the
// rule that it replaces, empty for a new one: what the user cannot choose any
// more may stay in it. That does not hold if the form widens the rule to more
// clients, because each target is then a new grant.
type submission struct {
	saved *store.ToolRule
	wider bool
}

const widerHint = " Clear it, or keep the clients of the rule as they were."

// parseRule reads the form. The rule has the valid input also if the form is
// refused.
func (l *whitelist) parseRule(f url.Values, saved *store.ToolRule) *ruleForm {
	if saved == nil {
		saved = &store.ToolRule{}
	}
	scope := f.Get(scopeField)
	r := &store.ToolRule{ID: saved.ID, UserID: saved.UserID, Revision: saved.Revision,
		Name: strings.TrimSpace(f.Get(nameField)), AllKeys: scope == scopeAll}
	form := &ruleForm{rule: r, shown: l.shownPatterns(f[patternField]), unseen: map[store.ToolPattern]string{},
		sample: sampleOf(f)}
	var badKeys, badTools, badPatterns *fieldError
	r.KeyIDs, badKeys = l.chosenKeys(scope, f[clientField], saved)
	sub := submission{saved: saved, wider: !saved.AllKeys && (r.AllKeys ||
		slices.ContainsFunc(r.KeyIDs, func(id string) bool { return !slices.Contains(saved.KeyIDs, id) }))}
	r.Tools, badTools = l.chosenTools(f[toolField], sub)
	r.Patterns, badPatterns = l.chosenPatterns(f[futureField], sub, form.unseen)
	for _, bad := range []*fieldError{badTools, badPatterns} {
		if bad != nil {
			form.warning = strings.TrimSpace(form.warning + " " + bad.message)
		}
	}
	if len(f[toolField])+len(f[futureField]) == 0 {
		badTools = &fieldError{toolField, "Choose at least one tool."}
	}
	form.invalid = cmp.Or(badKeys, badTools, badPatterns)
	if utf8.RuneCountInString(r.Name) > maxRuleNameLen {
		form.invalid = &fieldError{nameField, "Use at most 80 characters for the name."}
	}
	return form
}

// unsaved returns the form for a page that shows why it was not saved, and the
// new state: the next submission is about this state. After a sample call it
// says nothing yet about refused input.
func (f *ruleForm) unsaved() *ruleForm {
	out := *f
	if f.sample.isAsked {
		out.invalid = nil
		return &out
	}
	out.warning = strings.TrimSpace(strings.Replace(f.warning, f.invalid.message, "", 1)) // shown at its field
	out.unseen = nil
	return &out
}

func (l *whitelist) chosenKeys(scope string, chosen []string, saved *store.ToolRule) ([]string, *fieldError) {
	var ids []string
	for _, k := range l.keys {
		if slices.Contains(chosen, k.ID) && (!k.Revoked() || slices.Contains(saved.KeyIDs, k.ID)) {
			ids = append(ids, k.ID)
		}
	}
	isUnknown := func(id string) bool { return !slices.Contains(ids, id) }
	switch {
	case scope == scopeAll:
		return ids, nil
	case scope != scopeSelected:
		return ids, &fieldError{scopeField, "Choose selected clients or all your clients."}
	case slices.ContainsFunc(chosen, isUnknown):
		return ids, &fieldError{scopeField, "A selected client is not available any more. Check the selection."}
	case len(ids) == 0:
		return ids, &fieldError{scopeField, "Choose at least one client."}
	}
	return ids, nil
}

func (l *whitelist) chosenTools(chosen []string, sub submission) (tools []store.ToolTarget, bad *fieldError) {
	for _, value := range chosen {
		t, keep, problem := l.chosenTool(value, sub)
		if problem != "" {
			bad = &fieldError{toolField, problem}
		}
		if keep && !slices.Contains(tools, t) {
			tools = append(tools, t)
		}
	}
	return tools, bad
}

// chosenTool finds a tool that the rule has already, or one that its server
// offers now. keep says that it stays selected in the form.
func (l *whitelist) chosenTool(value string, sub submission) (t store.ToolTarget, keep bool, problem string) {
	i := slices.IndexFunc(sub.saved.Tools, func(t store.ToolTarget) bool { return l.value(t) == value })
	if i >= 0 {
		t = sub.saved.Tools[i]
		if !sub.wider {
			return t, true, ""
		}
		if why := l.notOffered(t); why != "" {
			return t, true, "More clients cannot get " + t.FullName() + ": " + why + widerHint
		}
		return t, true, ""
	}
	_, tool, _ := strings.Cut(value, " ")
	for _, s := range l.servers {
		t = store.ToolTarget{Provider: s.Identity, Server: s.Name, Tool: tool}
		if tool == "" || t.Provider == "" || l.value(t) != value {
			continue
		}
		if why := l.notOffered(t); why != "" {
			return t, false, why + " Check the selection."
		}
		return t, true, ""
	}
	return t, false, "A selected tool or its server changed after you opened the form. Check the selection."
}
