package oauthserver

import (
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/ui"
)

// AuthorizeURI rebuilds the local authorize request that a consent form was
// rendered from, so an expired submission can restart there.
func AuthorizeURI(r *http.Request) string {
	q := url.Values{}
	for _, name := range []string{"response_type", "client_id", "redirect_uri",
		"code_challenge", "code_challenge_method", "state"} {
		if v := r.PostFormValue(name); v != "" {
			q.Set(name, v)
		}
	}
	return "/oauth/authorize?" + q.Encode()
}

// renderConsent serves the consent page: a grant is an identity (the right to
// list tools and ask for authorization), never the authorization to call tools.
func (s *Server) renderConsent(w http.ResponseWriter, r *http.Request, p *authorizeParams, status int,
	g *grantee, changed bool) {
	client, err := s.store.OAuthClientByID(r.Context(), p.clientID)
	name := p.clientID
	if err == nil && client.Name != "" {
		name = client.Name
	}
	account := ""
	if g.user != nil {
		account = g.user.Username
	}
	allowed, err := s.allowedByRules(r, g)
	if err != nil {
		s.logger.Error("consent: load whitelist", "error", err)
		s.writeError(w, http.StatusInternalServerError, "server_error", "could not load your whitelist")
		return
	}
	s.pages.Render(w, status, "consent", ui.Page{Title: "Authorize identity", Data: ui.ConsentData{
		Client:        name,
		ClientID:      p.clientID,
		RedirectURI:   p.redirectURI,
		CodeChallenge: p.codeChallenge,
		State:         p.state,
		Account:       account,
		Servers:       g.servers,
		Allowed:       allowed,
		SessionTTL:    ui.FormatDuration(s.cfg.SessionTTL),
		Grantee:       g.ref(),
		Changed:       changed,
		Label:         r.PostForm.Get("label"),
	}})
}

// allowedByRules names the tools that rules for all clients of the account let
// the new key call without a code.
func (s *Server) allowedByRules(r *http.Request, g *grantee) ([]string, error) {
	if g.user == nil {
		return nil, nil
	}
	rules, err := s.store.ListToolRules(r.Context(), g.user.ID)
	var out []string
	for _, rule := range rules {
		for _, t := range rule.Tools {
			if rule.AllKeys && slices.Contains(g.servers, t.Server) && !slices.Contains(out, t.FullName()) {
				out = append(out, t.FullName())
			}
		}
	}
	return out, err
}

// grantee is who gets the new key and for which servers. user is nil only if
// the server runs without accounts.
type grantee struct {
	user    *store.User
	servers []string
}

var errNoAccount = errors.New("no account for the request")

func (s *Server) granteeOf(r *http.Request) (*grantee, error) {
	if s.CurrentUser == nil {
		return &grantee{servers: s.cfg.UpstreamNames()}, nil
	}
	u := s.CurrentUser(r)
	if u == nil {
		return nil, errNoAccount
	}
	return &grantee{user: u, servers: allowedUpstreamNames(s.cfg, u.Username)}, nil
}

// ref identifies the account and the servers that a consent page showed, so
// that its form cannot grant anything else.
func (g *grantee) ref() string {
	parts := slices.Clone(g.servers)
	if g.user != nil {
		parts = append(parts, "", g.user.ID)
	}
	return store.HashSecret(strings.Join(parts, "\x00"))
}

// redirectToClient answers the client at its registered address.
func (s *Server) redirectToClient(w http.ResponseWriter, r *http.Request, p *authorizeParams, name, value string) {
	loc, err := url.Parse(p.redirectURI)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "unparsable redirect_uri")
		return
	}
	q := loc.Query()
	q.Set(name, value)
	q.Set("iss", s.cfg.BaseURL)
	if p.state != "" {
		q.Set("state", p.state)
	}
	loc.RawQuery = q.Encode()
	http.Redirect(w, r, loc.String(), http.StatusFound)
}
