package upstream

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// AuthRequest is a started OAuth link: the authorize URL to send the user to
// and the secrets the callback needs to finish it.
type AuthRequest struct {
	URL         string
	State       string
	Verifier    string
	RedirectURI string
}

// BeginLink builds an authorization-code + PKCE request for this upstream.
func (u *Upstream) BeginLink(redirectURI string) (*AuthRequest, error) {
	cfg := u.cfg.OAuth
	if cfg == nil {
		return nil, errors.New("upstream: oauth not configured for " + u.cfg.Name)
	}
	authz, err := url.Parse(cfg.AuthorizeURL)
	if err != nil {
		return nil, fmt.Errorf("upstream %s: authorize_url: %w", u.cfg.Name, err)
	}
	pkce, err := newPKCE()
	if err != nil {
		return nil, err
	}
	state, err := randomState()
	if err != nil {
		return nil, err
	}
	q := authz.Query()
	q.Set("response_type", "code")
	q.Set("redirect_uri", redirectURI)
	q.Set("code_challenge", pkce.challenge)
	q.Set("code_challenge_method", "S256")
	q.Set("state", state)
	q.Set(clientIDFormKey, cfg.ClientID)
	if len(cfg.Scopes) > 0 {
		q.Set("scope", strings.Join(cfg.Scopes, " "))
	}
	setResource(q, cfg.Resource)
	authz.RawQuery = q.Encode()
	return &AuthRequest{
		URL:         authz.String(),
		State:       state,
		Verifier:    pkce.verifier,
		RedirectURI: redirectURI,
	}, nil
}

// FinishLink exchanges the authorization code and stores the token set.
func (u *Upstream) FinishLink(ctx context.Context, req *AuthRequest, code string) error {
	if u.cfg.OAuth == nil {
		return errors.New("upstream: oauth not configured for " + u.cfg.Name)
	}
	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {req.RedirectURI},
		"code_verifier": {req.Verifier},
	}
	form.Set(clientIDFormKey, u.cfg.OAuth.ClientID)
	setResource(form, u.cfg.OAuth.Resource)
	tok, err := exchangeToken(ctx, u.httpc, u.cfg.OAuth.TokenURL, form)
	if err != nil {
		return err
	}
	tok.Upstream = u.cfg.Name
	tok.UserID, tok.Server = u.owner, u.cfg.TokenServer()
	return u.store.SaveUpstreamToken(ctx, tok)
}

// Linked reports whether the owner has a token for this server.
func (u *Upstream) Linked(ctx context.Context) (bool, error) {
	_, err := u.storedToken(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// storedToken returns the token of the owner. One for another server or
// provider, from before a change of the configuration, reads as not found.
func (u *Upstream) storedToken(ctx context.Context) (*store.UpstreamToken, error) {
	tok, err := u.store.GetUpstreamToken(ctx, u.cfg.Name, u.owner)
	if err != nil {
		return nil, err
	}
	if !TokenFits(tok.Server, &u.cfg) {
		return nil, store.ErrNotFound
	}
	return tok, nil
}

// TokenFits reports whether a stored token of server is for the upstream as it
// is configured now. A token without a known server never is.
func TokenFits(server string, c *config.UpstreamConfig) bool {
	return server != "" && server == c.TokenServer()
}

// LinkOptions parameterizes the one-time interactive linking flow.
type LinkOptions struct {
	OpenBrowser func(url string) error
	Stdout      io.Writer
}

// Link runs the interactive CLI linking flow: it starts a loopback callback
// server, prints (and optionally opens) the authorize URL, and finishes the
// link when the browser comes back.
func (u *Upstream) Link(ctx context.Context, opts LinkOptions) error {
	l, err := startLoopback(u.cfg.Name)
	if err != nil {
		return err
	}
	err = u.linkThrough(ctx, l, opts)
	l.finish(err)
	if err != nil {
		return err
	}
	if opts.Stdout != nil {
		_, _ = fmt.Fprintf(opts.Stdout, "Linked upstream %q.\n", u.cfg.Name)
	}
	return nil
}

func (u *Upstream) linkThrough(ctx context.Context, l *loopback, opts LinkOptions) error {
	req, err := u.BeginLink(fmt.Sprintf("http://127.0.0.1:%d/callback", l.port))
	if err != nil {
		return err
	}
	if opts.Stdout != nil {
		_, _ = fmt.Fprintf(opts.Stdout,
			"Open this URL to link upstream %q:\n\n%s\n\nWaiting for callback...\n", u.cfg.Name, req.URL)
	}
	if opts.OpenBrowser != nil {
		_ = opts.OpenBrowser(req.URL)
	}
	code, err := l.waitForCode(ctx, req.State, u.cfg.OAuth)
	if err != nil {
		return err
	}
	return u.FinishLink(ctx, req, code)
}

func setResource(v url.Values, resource string) {
	if resource != "" {
		v.Set("resource", resource)
	}
}

func randomState() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}
