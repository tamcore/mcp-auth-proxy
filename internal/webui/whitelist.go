package webui

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const (
	whitelistPath  = "/portal/whitelist"
	changedRule    = "The rule or its schedule changed. Reload the whitelist and review it again."
	scopeField     = "scope"
	scopeAll       = "all"
	scopeSelected  = "selected"
	clientField    = "client"
	toolField      = "tool"
	maxRuleNameLen = 80
	maxPatterns    = 20

	patternField    = "pattern"     // the patterns that the form shows
	futureField     = "future"      // those that also cover future tools, and tools with conditions
	newPatternField = "new_pattern" // text for one more
	previewField    = "preview"     // the button for it
)

// whitelist is what the page and its form work on: the user's rules, keys and
// the servers that their calls reach now.
type whitelist struct {
	rules        []*store.ToolRule
	schedules    []*store.Schedule
	scheduleForm *view.ScheduleEditor
	keys         []*store.Key
	servers      []upstream.Reachable
	value        func(store.ToolTarget) string // toolValue
	sign         func(string) string
	// catalog asks the servers for their tools, once.
	catalog func() []listing
}

func (ui *WebUI) loadWhitelist(ctx context.Context, user *store.User) (*whitelist, error) {
	schedules, scheduleErr := ui.store.ListSchedules(ctx, user.ID)
	rules, rulesErr := ui.store.ListToolRules(ctx, user.ID)
	keys, keysErr := ui.store.KeysOfUser(ctx, user.ID)
	servers, serversErr := ui.userServers(ctx, user)
	return &whitelist{schedules: schedules, rules: rules, keys: keys, servers: servers,
			value: ui.toolValue, sign: ui.sessions.sign,
			catalog: sync.OnceValue(func() []listing { return ui.toolCatalog(ctx, user, servers) })},
		errors.Join(scheduleErr, rulesErr, keysErr, serversErr)
}

func (l *whitelist) rule(id string) *store.ToolRule {
	i := slices.IndexFunc(l.rules, func(r *store.ToolRule) bool { return r.ID == id })
	if i < 0 {
		return nil
	}
	return l.rules[i]
}

// Sign the reviewed rule and schedule together. During previews the new
// selection may differ from the original link. The empty value creates a rule.
func (l *whitelist) ruleValue(r *store.ToolRule) string {
	if r.ID == "" {
		return ""
	}
	return r.ID + " " + l.sign(fmt.Sprintf("rule-version\x00%q %q %d %q",
		r.UserID, r.ID, r.Revision, l.scheduleValue(r.PreviousSchedule)))[:32]
}

func (l *whitelist) checkedRule(w http.ResponseWriter, value string) (*store.ToolRule, bool) {
	id, _, _ := strings.Cut(value, " ")
	rule := l.rule(id)
	if rule == nil {
		http.Error(w, "this rule does not exist any more", http.StatusNotFound)
		return nil, false
	}
	if value != l.ruleValue(rule) {
		http.Error(w, changedRule, http.StatusConflict)
		return nil, false
	}
	return rule, true
}

func newRuleID() string { return "r_" + strings.ToLower(rand.Text()[:16]) }

// toolValue names a tool of an exact server in the form. The hash is keyed: only
// a tool that a page showed has a value, and the page hides the provider, which
// is a fingerprint of an address or command.
func (ui *WebUI) toolValue(t store.ToolTarget) string {
	return ui.sessions.sign(fmt.Sprintf("rule-tool\x00%q %q %q", t.Provider, t.Server, t.Tool))[:32] + " " + t.Tool
}

// handleWhitelist shows the rules, and the form for a new or an existing one.
func (ui *WebUI) handleWhitelist(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	list, ok := ui.whitelistFor(w, r, user)
	if !ok {
		return
	}
	var open *store.ToolRule
	if q := r.URL.Query(); q.Has("edit") {
		if open = list.rule(q.Get("edit")); open == nil {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
	} else if q.Has(scheduleField) {
		list.scheduleForm = list.scheduleEditor(q.Get(scheduleField))
		if list.scheduleForm == nil {
			http.NotFound(w, r)
			return
		}
	} else if q.Has("add") {
		open = &store.ToolRule{}
	}
	if open == nil {
		ui.renderWhitelist(w, user, list, nil)
		return
	}
	ui.renderWhitelist(w, user, list, &ruleForm{rule: open})
}

func (ui *WebUI) whitelistFor(w http.ResponseWriter, r *http.Request, user *store.User) (*whitelist, bool) {
	list, err := ui.loadWhitelist(r.Context(), user)
	if err != nil {
		ui.logger.Error("load whitelist", "user", user.Username, "error", err)
		http.Error(w, "could not load your whitelist", http.StatusInternalServerError)
		return nil, false
	}
	if !list.schedulesCurrent() {
		http.Error(w, changedSchedule, http.StatusConflict)
		return nil, false
	}
	return list, true
}

// ruleForm is the open form. shown has the patterns on it that the rule does not
// have, text what the user entered as a new one, invalid why it was refused.
type ruleForm struct {
	editing   *view.RuleEdit
	previewed bool
	rule      *store.ToolRule
	shown     []store.ToolPattern
	text      string
	invalid   *fieldError
	// warning says what changed in the selection since the user saw it. unseen
	// has the submitted values of the patterns that this is about: a preview of
	// another pattern does not count as a review of them.
	warning string
	unseen  map[store.ToolPattern]string
	sample  sampleCall
}

// renderWhitelist shows the page, with the form if it is not nil.
func (ui *WebUI) renderWhitelist(w http.ResponseWriter, user *store.User, list *whitelist, form *ruleForm) {
	data := view.WhitelistData{Schedules: list.scheduleRows(), ScheduleEditor: list.scheduleForm}
	for _, rule := range list.rules {
		data.Rules = append(data.Rules, list.listed(rule))
	}
	status := http.StatusOK
	if data.ScheduleEditor != nil && data.ScheduleEditor.Error != "" {
		status = http.StatusBadRequest
	}
	if form != nil {
		open := form.rule
		data.Editor = &view.RuleEditor{ID: open.ID, Name: open.Name, AllKeys: open.AllKeys,
			Value:         list.ruleValue(open),
			ScheduleValue: list.scheduleValue(open.Schedule), PreviousSchedule: list.scheduleValue(open.PreviousSchedule),
			Keys: list.keyChoices(open), Servers: list.toolChoices(open, list.catalog()),
			Patterns: list.patternRows(form), PatternText: form.text, Warning: form.warning,
			Conditions: list.conditionCards(form), Editing: form.editing, Previewed: form.previewed}
		data.Editor.Sample = list.sample(form, data.Editor.Conditions)
		if form.invalid != nil {
			data.Editor.Field, data.Editor.Message = form.invalid.field, form.invalid.message
			status = http.StatusBadRequest
		}
	}
	w.Header().Set("Cache-Control", "no-store") // the list must show what applies now
	ui.pages.Render(w, status, "whitelist", page("Tool whitelist", user, data))
}

func (l *whitelist) listed(r *store.ToolRule) view.Rule {
	out := view.Rule{ID: r.ID, Value: l.ruleValue(r), Name: ruleName(r), AllKeys: r.AllKeys}
	if r.Schedule != nil {
		out.ScheduleID, out.ScheduleName = r.Schedule.ID, r.Schedule.Name
	}
	for _, k := range l.keyChoices(r) {
		if k.Selected {
			out.Keys = append(out.Keys, k)
		}
	}
	for _, t := range r.Tools {
		missing := !upstream.Reaches(l.servers, t.Provider, t.Server)
		out.Stale = out.Stale || missing
		out.Tools = append(out.Tools, view.RuleTool{Name: t.FullName(), Missing: missing})
	}
	var isStale bool
	out.Conditions, isStale = l.listedConditions(r)
	out.Stale = out.Stale || isStale
	for _, p := range r.Patterns {
		if p.Conditions != "" {
			continue
		}
		missing := !upstream.Reaches(l.servers, p.Provider, p.Server)
		out.Stale = out.Stale || missing
		out.Patterns = append(out.Patterns, view.RulePattern{Name: p.FullName(), Future: true, Missing: missing})
	}
	return out
}

func ruleName(r *store.ToolRule) string {
	if r.Name == "" {
		return "Unnamed rule"
	}
	return r.Name
}

// keyChoices lists the keys that work, and revoked ones that the rule has.
func (l *whitelist) keyChoices(r *store.ToolRule) []view.RuleKey {
	var out []view.RuleKey
	for _, k := range l.keys {
		selected := slices.Contains(r.KeyIDs, k.ID)
		if !k.Revoked() || selected {
			out = append(out, view.RuleKey{ID: k.ID, Label: k.Label, Ref: k.Ref(), Kind: k.Kind,
				Revoked: k.Revoked(), Selected: selected})
		}
	}
	return out
}

// toolChoices lists the tools of every server, and those of the rule that no
// server offers now.
func (l *whitelist) toolChoices(r *store.ToolRule, answers []listing) []view.RuleServer {
	out := make([]view.RuleServer, 0, len(l.servers))
	for i := range l.servers {
		c := &l.servers[i]
		s := view.RuleServer{Name: c.Name, Problem: answers[i].problem}
		for _, listed := range answers[i].tools {
			t := store.ToolTarget{Provider: c.Identity, Server: c.Name, Tool: listed.Name}
			s.Tools = append(s.Tools, view.RuleTool{Value: l.value(t), Name: listed.Name, Writes: !listed.readOnly,
				Selected: slices.Contains(r.Tools, t), Covered: coveredBy(r.Patterns, t)})
		}
		for _, t := range r.Tools {
			if t.Provider == c.Identity && !answers[i].offers(t.Tool) {
				s.Tools = append(s.Tools, view.RuleTool{Value: l.value(t), Name: t.Tool, Missing: true, Selected: true})
			}
		}
		out = append(out, s)
	}
	last := ""
	for _, t := range r.Tools { // sorted by server and provider
		if upstream.Reaches(l.servers, t.Provider, t.Server) {
			continue
		}
		if t.Provider != last {
			last = t.Provider
			out = append(out, view.RuleServer{Name: t.Server, Problem: "This server was removed or replaced, " +
				"or its account or credential changed. Its tools stay in the rule until you clear them, but they allow nothing."})
		}
		s := &out[len(out)-1]
		s.Tools = append(s.Tools, view.RuleTool{Value: l.value(t), Name: t.Tool, Missing: true, Selected: true})
	}
	return out
}

// handleSaveRule creates a rule, or replaces the one that the form names.
func (ui *WebUI) handleSaveRule(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "unreadable form", http.StatusBadRequest)
		return
	}
	list, ok := ui.whitelistFor(w, r, user)
	if !ok {
		return
	}
	var saved *store.ToolRule
	if value := r.PostForm.Get("id"); value != "" {
		if saved, ok = list.checkedRule(w, value); !ok {
			return
		}
	}
	selected, valid := list.scheduleChoice(r.PostForm, saved)
	if !valid {
		http.Error(w, changedSchedule, http.StatusConflict)
		return
	}
	form, save := list.submittedRule(r.PostForm, saved)
	form.rule.Schedule = selected
	if saved != nil {
		form.rule.PreviousSchedule = saved.Schedule
	}
	if !save {
		ui.renderWhitelist(w, user, list, form)
		return
	}
	ui.saveRule(w, r, user, form.rule, saved == nil)
}

func (ui *WebUI) saveRule(w http.ResponseWriter, r *http.Request, user *store.User, rule *store.ToolRule, isNew bool) {
	rule.UserID, rule.CreatedAt = user.ID, time.Now().UTC()
	if isNew {
		rule.ID = newRuleID()
	}
	if rule.AllKeys {
		rule.KeyIDs = nil
	}
	err := ui.store.SaveToolRule(r.Context(), rule, isNew)
	if errors.Is(err, store.ErrChanged) {
		http.Error(w, changedRule, http.StatusConflict)
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "the rule or one of its clients does not exist any more", http.StatusNotFound)
		return
	}
	if err != nil {
		ui.logger.Error("save tool rule", "user", user.Username, "error", err)
		http.Error(w, "could not save the rule", http.StatusInternalServerError)
		return
	}
	ui.logger.Info("tool rule saved", "rule", rule.ID, "user", user.Username, "all_keys", rule.AllKeys,
		"keys", rule.KeyIDs, "tools", fullNames(rule.Tools), "patterns", logNames(rule.Patterns))
	http.Redirect(w, r, whitelistPath+"#"+rule.ID, http.StatusSeeOther)
}

func fullNames(tools []store.ToolTarget) []string {
	out := make([]string, len(tools))
	for i, t := range tools {
		out[i] = t.FullName()
	}
	return out
}

func logNames(patterns []store.ToolPattern) []string {
	out := make([]string, len(patterns))
	for i, p := range patterns {
		out[i] = p.LogName()
	}
	return out
}

func (ui *WebUI) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	list, ok := ui.whitelistFor(w, r, user)
	if !ok {
		return
	}
	rule, ok := list.checkedRule(w, r.PostFormValue("id"))
	if !ok {
		return
	}
	id := rule.ID
	err := ui.store.DeleteToolRule(r.Context(), user.ID, id, rule.Revision, rule.Schedule)
	if errors.Is(err, store.ErrChanged) {
		http.Error(w, changedRule, http.StatusConflict)
		return
	}
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		ui.logger.Error("remove tool rule", "rule", id, "error", err)
		http.Error(w, "could not remove the rule", http.StatusInternalServerError)
		return
	}
	ui.logger.Info("tool rule removed", "rule", id, "user", user.Username)
	http.Redirect(w, r, whitelistPath, http.StatusSeeOther)
}
