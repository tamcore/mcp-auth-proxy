package upstream

import (
	"context"
	"slices"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// Reachable is a server that the calls of a user reach now. Identity is
// ProviderOf, empty for a server that needs a link and has none.
type Reachable struct {
	config.UpstreamConfig
	Identity string
}

// ReachableBy returns the servers of a user, once per name.
func ReachableBy(ctx context.Context, st *store.Store, user *store.User,
	configured []config.UpstreamConfig) ([]Reachable, error) {
	own, err := st.ListUserUpstreams(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	linked, err := st.LinkedUpstreams(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	return Resolve(configured, own, user, linked), nil
}

// Resolve is ReachableBy for data that is already loaded. As in the proxy, an
// own server that may run wins over a configured one.
func Resolve(configured []config.UpstreamConfig, own []*store.UserUpstream, user *store.User,
	linked map[string]store.UpstreamLink) []Reachable {
	out := make([]Reachable, 0, len(own)+len(configured))
	for _, u := range own {
		if u.Runnable(user.Admin) {
			c := u.Config()
			out = append(out, Reachable{c, c.Provider()})
		}
	}
	for _, c := range configured {
		if c.Allows(user.Username) && !slices.ContainsFunc(out, func(o Reachable) bool { return o.Name == c.Name }) {
			out = append(out, Reachable{c, ProviderOf(&c, linked[c.Name])})
		}
	}
	return out
}

// Reaches reports whether one of these servers and links is exactly this one.
func Reaches(servers []Reachable, provider, server string) bool {
	return IndexOf(servers, provider, server) >= 0
}

// IndexOf returns the index of exactly this server and link, or -1.
func IndexOf(servers []Reachable, provider, server string) int {
	return slices.IndexFunc(servers, func(r Reachable) bool {
		return provider != "" && r.Name == server && r.Identity == provider
	})
}
