package webui

import (
	"context"
	"fmt"
	"slices"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const (
	sessionField = "session" // what a session is for
	sessionAll   = "all"     // the explicit choice of all servers
	sessionEvery = "every"   // to end every session of the key
)

// sessionValue names what a session is for in a form. The hash is keyed, because
// the provider is a fingerprint of an address or command that the page hides.
func (ui *WebUI) sessionValue(s store.Scope) string {
	if s.AllServers {
		return sessionAll
	}
	return ui.sessions.sign(fmt.Sprintf("session-server\x00%q %q", s.Provider, s.Server))[:32]
}

// eligible returns the servers for which the key can get a session now.
func eligible(key []string, servers []upstream.Reachable) []store.Scope {
	var out []store.Scope
	for _, s := range servers {
		if s.Identity != "" && slices.Contains(key, s.Name) {
			out = append(out, store.Scope{Server: s.Name, Provider: s.Identity})
		}
	}
	return out
}

// chosenScope reads the choice for a new session. Nothing but the explicit value
// means all servers.
func (ui *WebUI) chosenScope(value string, key *store.Key, servers []upstream.Reachable) (store.Scope, *fieldError) {
	if value == "" {
		return store.Scope{}, &fieldError{sessionField, "Choose a server, or all servers."}
	}
	choices := append(eligible(key.Upstreams, servers), store.AllServers())
	i := slices.IndexFunc(choices, func(s store.Scope) bool { return ui.sessionValue(s) == value })
	if i < 0 {
		return store.Scope{}, &fieldError{sessionField, "This server, its linked account or the servers of the key " +
			"changed. Choose again."}
	}
	return choices[i], nil
}

// endSession ends the session that value names, or every one. It returns for what
// the session was; one that ended already is no error.
func (ui *WebUI) endSession(ctx context.Context, user *store.User, key *store.Key, value string) (string, error) {
	now := time.Now().UTC()
	if value == sessionEvery {
		return "every session", ui.store.EndSessions(ctx, key.ID, now)
	}
	open, err := ui.store.SessionsOfUser(ctx, user.ID, now)
	if err != nil {
		return "", err
	}
	i := slices.IndexFunc(open[key.ID], func(s store.Session) bool { return ui.sessionValue(s.Scope) == value })
	if i < 0 {
		return "none", nil
	}
	scope := open[key.ID][i].Scope
	return scopeName(scope), ui.store.EndSession(ctx, key.ID, scope)
}

func scopeName(s store.Scope) string {
	if s.AllServers {
		return "all servers"
	}
	return s.Server
}

// showSessions fills the sessions of a key and the servers for a new one.
func (ui *WebUI) showSessions(k *view.Key, open []store.Session, servers []upstream.Reachable) {
	names := make([]string, len(k.Upstreams))
	for i, u := range k.Upstreams {
		names[i] = u.Name
	}
	now := eligible(names, servers)
	for _, s := range now {
		k.Scopes = append(k.Scopes, view.SessionScope{Name: s.Server, Value: ui.sessionValue(s)})
	}
	for _, s := range open {
		if s.AllServers {
			k.AuthorizedUntil = &s.ExpiresAt
		}
		k.Sessions = append(k.Sessions, view.KeySession{
			Name: s.Server, Value: ui.sessionValue(s.Scope), Until: s.ExpiresAt,
			Unused: !s.AllServers && !slices.Contains(now, s.Scope)})
	}
}
