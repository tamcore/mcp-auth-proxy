package webui

import (
	"context"
	"errors"
	"fmt"
	"slices"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const (
	serverGlobal = "global"
	serverShared = "shared"
	serverOwn    = "own"
)

func configKind(u *config.UpstreamConfig) string {
	if u.Global() {
		return serverGlobal
	}
	return serverShared
}

// effectiveServers lists each server name once, with the provider that the
// proxy uses for it: the user's own server wins over a configured one. Own
// servers that may not run follow at the end; they are never used.
func effectiveServers(configured []config.UpstreamConfig, own []*store.UserUpstream, admin bool,
	linked map[string]store.UpstreamLink) []view.Server {
	var out, unusable []view.Server
	ownByName := map[string]view.Server{}
	for _, u := range own {
		s := view.Server{Name: u.Name, Kind: serverOwn, Source: source(u.URL, u.Command), ID: u.ID}
		if !u.Runnable(admin) {
			s.Unusable = true
			unusable = append(unusable, s)
			continue
		}
		s.CanEditURL = u.URL != "" && len(u.Command) == 0
		s.HasBearer = s.CanEditURL && isBearer(u.Headers[authorizationHeader])
		if s.CanEditURL && isPlainURL(u.URL) {
			s.PlainURL = u.URL
		}
		ownByName[u.Name] = s
	}
	for i := range configured {
		u := &configured[i]
		if s, ok := ownByName[u.Name]; ok {
			s.Replaces = configKind(u)
			out = append(out, s)
			delete(ownByName, u.Name)
			continue
		}
		link, isLinked := linked[u.Name]
		out = append(out, view.Server{Name: u.Name, Kind: configKind(u), Source: source(u.URL, u.Command),
			OAuth: u.OAuth != nil, Linked: isLinked && upstream.TokenFits(link.Server, u)})
	}
	for _, u := range own {
		if s, ok := ownByName[u.Name]; ok && s.ID == u.ID {
			out = append(out, s)
		}
	}
	return append(out, unusable...)
}

// keyServers returns the servers assigned to a key, each once, and marks those
// that no longer exist for the user.
func keyServers(names []string, servers []view.Server) []view.KeyServer {
	var out []view.KeyServer
	for _, name := range names {
		if slices.ContainsFunc(out, func(k view.KeyServer) bool { return k.Name == name }) {
			continue
		}
		usable := slices.ContainsFunc(servers, func(s view.Server) bool { return s.Name == name && !s.Unusable })
		out = append(out, view.KeyServer{Name: name, Missing: !usable})
	}
	return out
}

// validateChosenUpstreams checks that every chosen name is available to the
// user and returns the names once each, in the order the portal lists them.
func (ui *WebUI) validateChosenUpstreams(ctx context.Context, user *store.User, chosen []string) ([]string, error) {
	own, err := ui.store.ListUserUpstreams(ctx, user.ID)
	if err != nil {
		ui.logger.Error("list user upstreams", "error", err)
		return nil, errors.New("could not load your servers")
	}
	var available []string
	for _, s := range effectiveServers(ui.allowedUpstreams(user.Username), own, user.Admin, nil) {
		if !s.Unusable {
			available = append(available, s.Name)
		}
	}
	for _, name := range chosen {
		if !slices.Contains(available, name) {
			return nil, fmt.Errorf("upstream %q is not available to you", name)
		}
	}
	return slices.DeleteFunc(available, func(name string) bool { return !slices.Contains(chosen, name) }), nil
}
