package webui

import (
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const (
	whitelistPath  = "/portal/whitelist"
	scopeField     = "scope"
	scopeAll       = "all"
	scopeSelected  = "selected"
	clientField    = "client"
	toolField      = "tool"
	maxRuleNameLen = 80
	maxPatterns    = 20

	patternField    = "pattern"     // the patterns that the form shows
	futureField     = "future"      // those that also cover future tools
	newPatternField = "new_pattern" // text for one more
	previewField    = "preview"     // the button for it
)

// whitelist is what the page and its form work on: the user's rules, keys and
// the servers that their calls reach now.
type whitelist struct {
	rules   []*store.ToolRule
	keys    []*store.Key
	servers []upstream.Reachable
	value   func(store.ToolTarget) string // toolValue
	sign    func(string) string
	// catalog asks the servers for their tools, once.
	catalog func() []listing
}

func (ui *WebUI) loadWhitelist(ctx context.Context, user *store.User) (*whitelist, error) {
	rules, rulesErr := ui.store.ListToolRules(ctx, user.ID)
	keys, keysErr := ui.store.KeysOfUser(ctx, user.ID)
	servers, serversErr := ui.userServers(ctx, user)
	return &whitelist{rules: rules, keys: keys, servers: servers, value: ui.toolValue, sign: ui.sessions.sign,
			catalog: sync.OnceValue(func() []listing { return ui.toolCatalog(ctx, user, servers) })},
		errors.Join(rulesErr, keysErr, serversErr)
}

func (l *whitelist) rule(id string) *store.ToolRule {
	i := slices.IndexFunc(l.rules, func(r *store.ToolRule) bool { return r.ID == id })
	if i < 0 {
		return nil
	}
	return l.rules[i]
}

func newRuleID() string { return "r_" + strings.ToLower(rand.Text()[:16]) }

// toolValue names a tool of an exact server in the form. The provider is keyed,
// because it is a fingerprint of an address or command that the page hides.
func (ui *WebUI) toolValue(t store.ToolTarget) string {
	return ui.sessions.sign("rule-tool\x00" + t.Provider)[:32] + " " + t.Tool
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
	return list, true
}

// ruleForm is the open form. shown has the patterns on it that the rule does not
// have, text what the user entered as a new one, invalid why it was refused.
type ruleForm struct {
	rule    *store.ToolRule
	shown   []store.ToolPattern
	text    string
	invalid *fieldError
}

// renderWhitelist shows the page, with the form if it is not nil.
func (ui *WebUI) renderWhitelist(w http.ResponseWriter, user *store.User, list *whitelist, form *ruleForm) {
	data := view.WhitelistData{}
	for _, rule := range list.rules {
		data.Rules = append(data.Rules, list.listed(rule))
	}
	status := http.StatusOK
	if form != nil {
		open := form.rule
		data.Editor = &view.RuleEditor{ID: open.ID, Name: open.Name, AllKeys: open.AllKeys,
			Keys: list.keyChoices(open), Servers: list.toolChoices(open, list.catalog()),
			Patterns: list.patternRows(open, form.shown), PatternText: form.text}
		if form.invalid != nil {
			data.Editor.Field, data.Editor.Message = form.invalid.field, form.invalid.message
			status = http.StatusBadRequest
		}
	}
	w.Header().Set("Cache-Control", "no-store") // the list must show what applies now
	ui.pages.Render(w, status, "whitelist", page("Tool whitelist", user, data))
}

func (l *whitelist) listed(r *store.ToolRule) view.Rule {
	out := view.Rule{ID: r.ID, Name: ruleName(r), AllKeys: r.AllKeys}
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
	for _, p := range r.Patterns {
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
			t := store.ToolTarget{Provider: c.Identity, Server: c.Name, Tool: listed.name}
			s.Tools = append(s.Tools, view.RuleTool{Value: l.value(t), Name: listed.name, Writes: !listed.readOnly,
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

// parseRule reads the form. The rule has the valid input also if the form is
// refused. saved is the rule that it replaces, nil for a new one: what the user
// cannot choose any more may only stay.
func (l *whitelist) parseRule(f url.Values, saved *store.ToolRule) (*store.ToolRule, *fieldError) {
	if saved == nil {
		saved = &store.ToolRule{}
	}
	scope := f.Get(scopeField)
	r := &store.ToolRule{ID: f.Get("id"), Name: strings.TrimSpace(f.Get(nameField)), AllKeys: scope == scopeAll}
	var badKeys, badTools *fieldError
	r.KeyIDs, badKeys = l.chosenKeys(scope, f[clientField], saved)
	r.Tools, badTools = l.chosenTools(f[toolField], saved)
	patterns, badPatterns := l.chosenPatterns(f[futureField], saved)
	r.Patterns = patterns
	if len(f[toolField])+len(f[futureField]) == 0 {
		badTools = &fieldError{toolField, "Choose at least one tool."}
	}
	if utf8.RuneCountInString(r.Name) > maxRuleNameLen {
		return r, &fieldError{nameField, "Use at most 80 characters for the name."}
	}
	return r, cmp.Or(badKeys, badTools, badPatterns)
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

func (l *whitelist) chosenTools(chosen []string, saved *store.ToolRule) (tools []store.ToolTarget, bad *fieldError) {
	for _, value := range chosen {
		t, problem := l.chosenTool(value, saved)
		if problem != "" {
			bad = &fieldError{toolField, problem + " Check the selection."}
		} else if !slices.Contains(tools, t) {
			tools = append(tools, t)
		}
	}
	return tools, bad
}

// chosenTool finds a tool that the rule has already, or one that its server
// offers now. problem is empty if it does.
func (l *whitelist) chosenTool(value string, saved *store.ToolRule) (_ store.ToolTarget, problem string) {
	if i := slices.IndexFunc(saved.Tools, func(t store.ToolTarget) bool { return l.value(t) == value }); i >= 0 {
		return saved.Tools[i], ""
	}
	_, tool, _ := strings.Cut(value, " ")
	for i := range l.servers {
		t := store.ToolTarget{Provider: l.servers[i].Identity, Server: l.servers[i].Name, Tool: tool}
		if tool != "" && t.Provider != "" && l.value(t) == value {
			if answer := l.catalog()[i]; !answer.offers(tool) {
				return t, cmp.Or(answer.problem, "The server does not offer "+t.FullName()+" any more.")
			}
			return t, ""
		}
	}
	return store.ToolTarget{}, "The server of a selected tool changed after you opened the form."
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
	id := r.PostForm.Get("id")
	saved := list.rule(id)
	if id != "" && saved == nil {
		http.Error(w, "this rule does not exist any more", http.StatusNotFound)
		return
	}
	rule, invalid := list.parseRule(r.PostForm, saved)
	form := &ruleForm{rule: rule, shown: list.shownPatterns(r.PostForm[patternField]), invalid: invalid}
	if text := strings.TrimSpace(r.PostForm.Get(newPatternField)); text != "" || r.PostForm.Has(previewField) {
		ui.renderWhitelist(w, user, list, list.preview(text, form))
		return
	}
	if invalid != nil {
		ui.renderWhitelist(w, user, list, form)
		return
	}
	rule.UserID, rule.CreatedAt = user.ID, time.Now().UTC()
	if saved == nil {
		rule.ID = newRuleID()
	}
	if rule.AllKeys {
		rule.KeyIDs = nil
	}
	err := ui.store.SaveToolRule(r.Context(), rule, saved == nil)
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
		"keys", rule.KeyIDs, "tools", fullNames(rule.Tools), "future_patterns", fullNames(rule.Patterns))
	http.Redirect(w, r, whitelistPath+"#"+rule.ID, http.StatusSeeOther)
}

func fullNames[T interface{ FullName() string }](tools []T) []string {
	out := make([]string, len(tools))
	for i, t := range tools {
		out[i] = t.FullName()
	}
	return out
}

func (ui *WebUI) handleDeleteRule(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	_ = r.ParseForm()
	id := r.PostForm.Get("id")
	err := ui.store.DeleteToolRule(r.Context(), user.ID, id)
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
