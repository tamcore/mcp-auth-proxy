package oauthserver

import (
	"net/http"
	"net/url"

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

// renderConsent serves the honest consent page: logging in grants an identity
// (the right to list tools and ask for authorization), never tool-call
// authorization, which always requires the one-time code.
func (s *Server) renderConsent(w http.ResponseWriter, r *http.Request, p *authorizeParams) {
	client, err := s.store.OAuthClientByID(r.Context(), p.clientID)
	name := p.clientID
	if err == nil && client.Name != "" {
		name = client.Name
	}
	s.pages.Render(w, http.StatusOK, "consent", ui.Page{Title: "Authorize identity", Data: ui.ConsentData{
		Client:        name,
		ClientID:      p.clientID,
		RedirectURI:   p.redirectURI,
		CodeChallenge: p.codeChallenge,
		State:         p.state,
	}})
}
