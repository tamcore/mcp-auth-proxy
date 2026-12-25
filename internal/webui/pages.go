package webui

import (
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/scrub"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

func navUser(u *store.User) *view.User {
	return &view.User{Name: u.Username, Admin: u.Admin}
}

// source names where a server is, without the parts of its address or command
// that can carry a credential.
func source(url string, command []string) string {
	if url != "" {
		return scrub.URL(url)
	}
	return "command: " + scrub.Command(command)
}

func portalData(globals []config.UpstreamConfig, own []*store.UserUpstream,
	keys []*store.Key, cfg *config.Config, newToken string,
	linked map[string]store.UpstreamLink, admin bool) view.PortalData {
	d := view.PortalData{NewToken: newToken}
	if newToken != "" {
		d.MCPEndpoint = strings.TrimRight(cfg.BaseURL, "/") + "/mcp"
		d.MCPURL = d.MCPEndpoint + "/" + newToken
	}
	d.Servers = effectiveServers(globals, own, admin, linked)
	d.DefaultTTL = view.FormatDuration(cfg.SessionTTL)
	for _, k := range keys {
		v := view.Key{
			ID: k.ID, Ref: k.Ref(), Label: k.Label, Kind: k.Kind, Revoked: k.Revoked(),
			Upstreams: keyServers(k.Upstreams, d.Servers),
			LastUsed:  k.LastUsedAt, LastSuccess: k.LastSuccessAt, SessionTTL: view.FormatDuration(cfg.SessionTTL),
			CodeWaitUntil:   k.CodeWaitUntil,
			AllowedNetworks: formatNetworks(k.AllowedCIDRs), TrustedNetworks: formatNetworks(k.TrustedCIDRs),
			NetworksRev: networksRev(k.AllowedCIDRs, k.TrustedCIDRs),
		}
		if k.TTLSeconds > 0 {
			v.CustomTTL = view.FormatDuration(time.Duration(k.TTLSeconds) * time.Second)
			v.SessionTTL = v.CustomTTL
		}
		d.Keys = append(d.Keys, v)
	}
	for i := range d.Servers {
		if !d.Servers[i].Unusable {
			d.Servers[i].UsedBy = usedBy(d.Servers[i].Name, d.Keys)
		}
	}
	for _, c := range cfg.OAuth.Clients {
		d.OAuthClients = append(d.OAuthClients, c.Name)
	}
	return d
}

// usedBy names the keys that have the server and still work.
func usedBy(server string, keys []view.Key) string {
	var out []string
	for _, k := range keys {
		if !k.Revoked && k.Has(server) {
			out = append(out, k.Label+" #"+k.Ref)
		}
	}
	return strings.Join(out, ", ")
}

func responsesLabel(c config.AuditConfig) string {
	if c.LogResponses {
		return "logged"
	}
	return "not logged"
}

func page(title string, user *store.User, data any) view.Page {
	p := view.Page{Title: title, Data: data}
	if user != nil {
		p.User = navUser(user)
	}
	return p
}
