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
	"time"
	"unicode/utf8"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

const (
	whitelistPath  = "/portal/whitelist"
	scopeField     = "scope"
	scopeAll       = "all"
	scopeSelected  = "selected"
	clientField    = "client"
	toolField      = "tool"
	maxRuleNameLen = 80
)

// whitelist is what the page and its form work on: the user's rules, keys and
// the servers that their calls reach now.
type whitelist struct {
	rules   []*store.ToolRule
	keys    []*store.Key
	servers []config.UpstreamConfig
	value   func(store.ToolTarget) string // toolValue
}

func (ui *WebUI) loadWhitelist(ctx context.Context, user *store.User) (*whitelist, error) {
	rules, rulesErr := ui.store.ListToolRules(ctx, user.ID)
	keys, keysErr := ui.store.KeysOfUser(ctx, user.ID)
	servers, serversErr := ui.userServers(ctx, user)
	return &whitelist{rules: rules, keys: keys, servers: servers, value: ui.toolValue},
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

// isCurrent reports whether the user's calls reach this exact server.
func isCurrent(servers []config.UpstreamConfig, t store.ToolTarget) bool {
	return slices.ContainsFunc(servers, func(c config.UpstreamConfig) bool {
		return c.Name == t.Server && c.Provider() == t.Provider
	})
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
	ui.renderWhitelist(w, r, user, list, open, nil)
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

// renderWhitelist shows the page with the form for open, if any, and the error
// that refused it.
func (ui *WebUI) renderWhitelist(w http.ResponseWriter, r *http.Request, user *store.User, list *whitelist,
	open *store.ToolRule, invalid *fieldError) {
	data := view.WhitelistData{}
	for _, rule := range list.rules {
		data.Rules = append(data.Rules, list.listed(rule))
	}
	status := http.StatusOK
	if open != nil {
		answers := ui.toolCatalog(r.Context(), user, list.servers)
		data.Editor = &view.RuleEditor{ID: open.ID, Name: open.Name, AllKeys: open.AllKeys,
			Keys: list.keyChoices(open), Servers: list.toolChoices(open, answers)}
	}
	if invalid != nil {
		data.Editor.Field, data.Editor.Message = invalid.field, invalid.message
		status = http.StatusBadRequest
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
		missing := !isCurrent(l.servers, t)
		out.Stale = out.Stale || missing
		out.Tools = append(out.Tools, view.RuleTool{Name: t.FullName(), Missing: missing})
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
		for _, name := range answers[i].tools {
			t := store.ToolTarget{Provider: c.Provider(), Server: c.Name, Tool: name}
			s.Tools = append(s.Tools, view.RuleTool{Value: l.value(t), Name: name, Selected: slices.Contains(r.Tools, t)})
		}
		for _, t := range r.Tools {
			if t.Provider == c.Provider() && !slices.Contains(answers[i].tools, t.Tool) {
				s.Tools = append(s.Tools, view.RuleTool{Value: l.value(t), Name: t.Tool, Missing: true, Selected: true})
			}
		}
		out = append(out, s)
	}
	last := ""
	for _, t := range r.Tools { // sorted by server and provider
		if isCurrent(l.servers, t) {
			continue
		}
		if t.Provider != last {
			last = t.Provider
			out = append(out, view.RuleServer{Name: t.Server, Problem: "This server was removed or replaced. " +
				"Its tools stay in the rule until you clear them, but they allow nothing."})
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
	if utf8.RuneCountInString(r.Name) > maxRuleNameLen {
		return r, &fieldError{nameField, "Use at most 80 characters for the name."}
	}
	return r, cmp.Or(badKeys, badTools)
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
		t, ok := l.chosenTool(value, saved)
		if !ok {
			bad = &fieldError{toolField, "The server of a selected tool changed after you opened the form. " +
				"Check the selection."}
		} else if !slices.Contains(tools, t) {
			tools = append(tools, t)
		}
	}
	if len(chosen) == 0 {
		bad = &fieldError{toolField, "Choose at least one tool."}
	}
	return tools, bad
}

func (l *whitelist) chosenTool(value string, saved *store.ToolRule) (store.ToolTarget, bool) {
	_, tool, _ := strings.Cut(value, " ")
	for i := range l.servers {
		t := store.ToolTarget{Provider: l.servers[i].Provider(), Server: l.servers[i].Name, Tool: tool}
		if tool != "" && l.value(t) == value {
			return t, true
		}
	}
	i := slices.IndexFunc(saved.Tools, func(t store.ToolTarget) bool { return l.value(t) == value })
	if i < 0 {
		return store.ToolTarget{}, false
	}
	return saved.Tools[i], true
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
	if invalid != nil {
		ui.renderWhitelist(w, r, user, list, rule, invalid)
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
		"keys", rule.KeyIDs, "tools", fullNames(rule.Tools))
	http.Redirect(w, r, whitelistPath+"#"+rule.ID, http.StatusSeeOther)
}

func fullNames(tools []store.ToolTarget) []string {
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
