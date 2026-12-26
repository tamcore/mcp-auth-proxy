package webui

import (
	"fmt"
	"net/url"
	"slices"
	"strings"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

const (
	editEntryField   = "edit_entry"
	editingField     = "editing"
	replacementField = "replacement"
	cancelEditField  = "cancel_edit"
)

// submittedRule only returns true for a separate, valid save submission.
// Even pressing Enter in a replacement field can only request a preview.
func (l *whitelist) submittedRule(f url.Values, saved *store.ToolRule) (*ruleForm, bool) {
	form := l.parseRule(f, saved)
	if f.Has(editEntryField) || f.Has(editingField) || f.Has(replacementField) || f.Has(cancelEditField) {
		return l.editEntry(form, f), false
	}
	if text := strings.TrimSpace(f.Get(newPatternField)); text != "" || f.Has(previewField) {
		return l.preview(text, form), false
	}
	if form.sample.isAsked || form.invalid != nil {
		return form.unsaved(), false
	}
	return form, true
}

// editID identifies a checked entry or, with an empty pattern, a group on
// one exact server. It never grants access or substitutes for the review value.
func (l *whitelist) editID(p store.ToolPattern) string {
	return l.sign(fmt.Sprintf("rule-edit\x00%q %q %q %q", p.Provider, p.Server, p.Pattern, p.Conditions))[:32]
}

func (l *whitelist) editTarget(patterns []store.ToolPattern, id string) (store.ToolPattern, bool) {
	for _, p := range patterns {
		if l.editID(p) == id {
			return p, true
		}
		if group := exactly(p, ""); p.Conditions != "" && l.editID(group) == id {
			return group, true
		}
	}
	return store.ToolPattern{}, false
}

func inEdit(target, p store.ToolPattern) bool {
	return p == target || target.Pattern == "" && exactly(p, "") == target
}

// editEntry keeps the original checked entries in the form until the entire
// replacement is valid. Cancel and errors leave other draft changes intact.
func (l *whitelist) editEntry(form *ruleForm, f url.Values) *ruleForm {
	out := *form
	out.text, out.invalid, out.editing = f.Get(newPatternField), nil, nil
	out.sample.isAsked = false
	if f.Has(cancelEditField) {
		return &out
	}
	id := f.Get(editingField)
	if f.Has(editEntryField) {
		id = f.Get(editEntryField)
	}
	target, ok := l.editTarget(form.rule.Patterns, id)
	if !ok || f.Has(editEntryField) && form.warning != "" {
		out.invalid = &fieldError{patternField, "Check the selected tools and patterns before editing this entry."}
		return &out
	}
	edit := &view.RuleEdit{ID: id, Server: target.Server, Text: target.FullName(),
		Group: target.Pattern == "", Future: toolselect.IsPattern(target.Pattern)}
	if edit.Group {
		edit.Text = target.Conditions
		for _, p := range form.rule.Patterns {
			if inEdit(target, p) {
				edit.Entries = append(edit.Entries, p.Pattern)
			}
		}
	}
	out.editing = edit
	if f.Has(editEntryField) {
		return &out
	}
	edit.Text = f.Get(replacementField)
	if form.warning != "" {
		out.invalid = &fieldError{replacementField, "The selection changed. Cancel this edit and review it first."}
		return &out
	}
	next, why := l.replacement(target, strings.TrimSpace(edit.Text))
	if why == "" {
		why = l.replaceEntries(&out, target, next)
	}
	if why != "" {
		out.invalid = &fieldError{replacementField, why}
		return &out
	}
	out.editing, out.previewed = nil, true
	return &out
}

func (l *whitelist) replacement(p store.ToolPattern, text string) (store.ToolPattern, string) {
	if p.Pattern == "" {
		conditions, err := toolselect.ParseConditions(text)
		if err != nil {
			return p, upperFirst(err.Error()) + "."
		}
		p.Conditions = conditions.String()
		return p, ""
	}
	names := make([]string, len(l.servers))
	for i := range l.servers {
		names[i] = l.servers[i].Name
	}
	sel, err := toolselect.Parse(text, names)
	if err != nil {
		return p, upperFirst(err.Error()) + "."
	}
	switch {
	case sel.Server != p.Server:
		return p, "Keep the same server. To use another server, add a separate selection."
	case toolselect.IsPattern(sel.Tool) != toolselect.IsPattern(p.Pattern):
		return p, "Keep a single tool or a future pattern as originally selected."
	case p.Conditions != "" && len(sel.Conditions) == 0:
		return p, "Keep at least one condition. To allow any arguments, select the tool separately."
	}
	p.Pattern, p.Conditions = sel.Tool, sel.Conditions.String()
	return p, ""
}

// replaceEntries substitutes only checked entries. Never expand a snapshot
// back into a wildcard: tools may have been deliberately left out.
func (l *whitelist) replaceEntries(form *ruleForm, target, next store.ToolPattern) string {
	rule := *form.rule
	sample := form.sample
	rule.Patterns = make([]store.ToolPattern, 0, len(form.rule.Patterns))
	for _, p := range form.rule.Patterns {
		if inEdit(target, p) {
			old := p
			if target.Pattern == "" {
				p.Conditions = next.Conditions
			} else {
				p = next
			}
			tools, misfits, problem := l.sorted(p)
			switch {
			case problem != "":
				return problem
			case len(tools) == 0 && len(misfits) > 0:
				return upperFirst(noFit(misfits))
			case len(tools) == 0:
				return "No available tool matches " + p.Pattern + "."
			}
			sample.refreshExample(old, p, tools)
		}
		if !slices.Contains(rule.Patterns, p) {
			rule.Patterns = append(rule.Patterns, p)
		}
	}
	form.shown = updatedPreviews(form, target, next)
	if !l.allowsSample(&rule, form.sample) {
		form.sample = sample
	}
	form.rule = &rule
	return ""
}

// updatedPreviews keeps unchecked patterns available without selecting them.
// Checked patterns already appear through the updated rule.
func updatedPreviews(form *ruleForm, target, next store.ToolPattern) []store.ToolPattern {
	out := make([]store.ToolPattern, 0, len(form.shown))
	for _, p := range form.shown {
		if inEdit(target, p) {
			if slices.Contains(form.rule.Patterns, p) {
				continue
			}
			p.Conditions = next.Conditions
		}
		if !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	return out
}
