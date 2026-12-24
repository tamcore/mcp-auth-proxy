package oauthserver

import (
	"net/http"
	"net/url"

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
func (s *Server) renderConsent(w http.ResponseWriter, r *http.Request, p *authorizeParams) {
	client, err := s.store.OAuthClientByID(r.Context(), p.clientID)
	name := p.clientID
	if err == nil && client.Name != "" {
		name = client.Name
	}
	user, servers := s.owner(r)
	account := ""
	if user != nil {
		account = user.Username
	}
	s.pages.Render(w, http.StatusOK, "consent", ui.Page{Title: "Authorize identity", Data: ui.ConsentData{
		Client:        name,
		ClientID:      p.clientID,
		RedirectURI:   p.redirectURI,
		CodeChallenge: p.codeChallenge,
		State:         p.state,
		Account:       account,
		Servers:       servers,
		SessionTTL:    ui.FormatDuration(s.cfg.SessionTTL),
	}})
}

// owner returns the logged-in user, if there are accounts, and the servers that
// a new key gets.
func (s *Server) owner(r *http.Request) (*store.User, []string) {
	if s.CurrentUser != nil {
		if u := s.CurrentUser(r); u != nil {
			return u, allowedUpstreamNames(s.cfg, u.Username)
		}
	}
	return nil, s.cfg.UpstreamNames()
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
	if p.state != "" {
		q.Set("state", p.state)
	}
	loc.RawQuery = q.Encode()
	http.Redirect(w, r, loc.String(), http.StatusFound)
}
