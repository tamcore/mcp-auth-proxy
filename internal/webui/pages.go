package webui

import (
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

func navUser(u *store.User) *view.User {
	return &view.User{Name: u.Username, Admin: u.Admin}
}

func source(url string, command []string) string {
	if url != "" {
		return url
	}
	return "command: " + strings.Join(command, " ")
}

func portalData(globals []config.UpstreamConfig, own []*store.UserUpstream,
	keys []*store.Key, cfg *config.Config, newToken string, linked map[string]bool, admin bool) view.PortalData {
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
			AllowedNetworks: formatNetworks(k.AllowedCIDRs), TrustedNetworks: formatNetworks(k.TrustedCIDRs),
		}
		if k.TTLSeconds > 0 {
			v.CustomTTL = view.FormatDuration(time.Duration(k.TTLSeconds) * time.Second)
			v.SessionTTL = v.CustomTTL
		}
		d.Keys = append(d.Keys, v)
	}
	for _, c := range cfg.OAuth.Clients {
		d.OAuthClients = append(d.OAuthClients, c.Name)
	}
	return d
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
