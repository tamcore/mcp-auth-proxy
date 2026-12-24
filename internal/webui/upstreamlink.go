package webui

import (
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/scrub"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const linkTTL = 10 * time.Minute

type pendingLink struct {
	req      *upstream.AuthRequest
	name     string
	userID   string
	deadline time.Time
}

// ponytail: in-memory, lost on restart; fine for the single-replica proxy.
type pendingLinks struct {
	mu sync.Mutex
	m  map[string]pendingLink
}

func (p *pendingLinks) put(l pendingLink, now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, v := range p.m {
		if now.After(v.deadline) {
			delete(p.m, k)
		}
	}
	p.m[l.req.State] = l
}

// take removes and returns the user's pending link for state, if still valid.
// Another user's attempt leaves the link in place.
func (p *pendingLinks) take(state, userID string, now time.Time) (pendingLink, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	l, ok := p.m[state]
	if !ok || l.userID != userID {
		return pendingLink{}, false
	}
	delete(p.m, state)
	return l, now.Before(l.deadline)
}

// oauthUpstream returns a configured OAuth upstream the user may use.
func (ui *WebUI) oauthUpstream(name, username string) (config.UpstreamConfig, bool) {
	for _, u := range ui.cfg.Upstreams {
		if u.Name == name && u.OAuth != nil && u.Allows(username) {
			return u, true
		}
	}
	return config.UpstreamConfig{}, false
}

func (ui *WebUI) linkCallbackURL() string {
	return strings.TrimRight(ui.cfg.BaseURL, "/") + "/portal/upstream/callback"
}

// handleUpstreamLink starts linking the user's own account at an OAuth
// upstream and sends them to its authorize endpoint.
func (ui *WebUI) handleUpstreamLink(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	_ = r.ParseForm()
	c, ok := ui.oauthUpstream(r.PostForm.Get(nameField), user.Username)
	if !ok {
		http.Error(w, "unknown upstream or no oauth configured", http.StatusNotFound)
		return
	}
	up := upstream.NewFromConfig(c, ui.store, nil, ui.logger).WithOwner(user.ID)
	req, err := up.BeginLink(ui.linkCallbackURL())
	if err != nil {
		ui.logger.Error("begin upstream link", "upstream", c.Name, "error", scrub.Error(err))
		http.Error(w, "could not start link", http.StatusInternalServerError)
		return
	}
	now := time.Now()
	ui.links.put(pendingLink{req: req, name: c.Name, userID: user.ID, deadline: now.Add(linkTTL)}, now)
	http.Redirect(w, r, req.URL, http.StatusSeeOther)
}

// handleUpstreamCallback finishes the link the same user started and stores
// the token for that user only.
func (ui *WebUI) handleUpstreamCallback(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	q := r.URL.Query()
	l, ok := ui.links.take(q.Get("state"), user.ID, time.Now())
	if !ok {
		ui.renderPortal(w, r, user, http.StatusBadRequest,
			view.PortalData{Error: "Link request unknown or expired. Start it again."})
		return
	}
	c, ok := ui.oauthUpstream(l.name, user.Username)
	if !ok {
		http.Error(w, "unknown upstream", http.StatusNotFound)
		return
	}
	if !c.OAuth.IssuerFits(strings.Join(q["iss"], " "), q.Has("iss")) {
		ui.logger.Error("upstream link refused: the answer names another issuer, or none; see oauth.issuer",
			"upstream", l.name, "user", user.Username, "issuer", scrub.URL(q.Get("iss")))
		ui.renderPortal(w, r, user, http.StatusBadRequest,
			view.PortalData{Error: "Linking " + l.name + " was refused: the answer did not come from its authorization server."})
		return
	}
	if e := q.Get("error"); e != "" {
		ui.renderPortal(w, r, user, http.StatusBadRequest,
			view.PortalData{Error: "Authorization for " + l.name + " failed: " + linkError(e)})
		return
	}
	up := upstream.NewFromConfig(c, ui.store, nil, ui.logger).WithOwner(user.ID)
	if err := up.FinishLink(r.Context(), l.req, q.Get("code")); err != nil {
		ui.logger.Error("finish upstream link", "upstream", l.name, "user", user.Username,
			"error", scrub.Error(err))
		ui.renderPortal(w, r, user, http.StatusBadGateway,
			view.PortalData{Error: "Linking " + l.name + " failed. Try again later."})
		return
	}
	ui.upstreamsChanged(user.ID)
	ui.logger.Info("upstream linked", "upstream", l.name, "user", user.Username)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// linkError returns an error code of OAuth 2.0 or OpenID Connect that the
// authorization server sent. Any other text is not repeated.
func linkError(code string) string {
	switch code {
	case "access_denied", "invalid_request", "unauthorized_client", "unsupported_response_type", "invalid_scope",
		"server_error", "temporarily_unavailable", "login_required", "consent_required", "interaction_required",
		"account_selection_required":
		return code
	}
	return "unknown error"
}
