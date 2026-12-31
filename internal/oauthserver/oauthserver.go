// Package oauthserver is the client-facing OAuth 2.x authorization server:
// authorization-code + PKCE S256 (plain is rejected), exact redirect_uri match,
// only pre-registered clients, 10-minute single-use in-memory authorization
// codes, and no refresh tokens in v1. It grants identity only; tool-call
// authorization always goes through the OTP gate.
package oauthserver

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/identity"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	"github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// RFC 7636 lengths: an S256 challenge is unpadded base64url of 32 bytes.
const (
	challengeLen   = 43
	minVerifierLen = 43
	maxVerifierLen = 128
)

// authCode is a single-use, expiring in-memory authorization code.
type authCode struct {
	revision      string
	clientID      string
	redirectURI   string
	codeChallenge string
	keyID         string
	expiresAt     time.Time
}

// Server is the client-facing authorization server.
type Server struct {
	store  *store.Store
	cfg    *config.Config
	now    func() time.Time
	rand   io.Reader
	logger *slog.Logger
	pages  *ui.Renderer

	mu    sync.Mutex
	codes map[string]*authCode

	// CurrentUser resolves the logged-in web user for consent; set by the
	// server package. Nil means single-user mode (no user binding).
	CurrentUser func(*http.Request) *store.User
	// Offered asks servers of the user for their tools, for the consent page. The
	// result is by server name, without those that did not answer. Set by the
	// server package; nil means that the tools are not known.
	Offered func(context.Context, *store.User, []upstream.Reachable) map[string][]toolselect.Tool
}

// New syncs declarative registrations without touching portal clients.
func New(ctx context.Context, st *store.Store, cfg *config.Config, pages *ui.Renderer,
	logger *slog.Logger) (*Server, error) {
	if logger == nil {
		logger = slog.Default()
	}
	s := &Server{
		store:  st,
		cfg:    cfg,
		now:    func() time.Time { return time.Now().UTC() },
		rand:   rand.Reader,
		logger: logger,
		pages:  pages,
		codes:  map[string]*authCode{},
	}
	keep := make([]string, 0, len(cfg.OAuth.Clients))
	for i := range cfg.OAuth.Clients {
		keep = append(keep, cfg.OAuth.Clients[i].ClientID)
		c := &store.OAuthClient{
			ClientID:     cfg.OAuth.Clients[i].ClientID,
			Name:         cfg.OAuth.Clients[i].Name,
			RedirectURIs: cfg.OAuth.Clients[i].RedirectURIs,
			Confidential: cfg.OAuth.Clients[i].Confidential,
			CreatedAt:    s.now(),
		}
		if err := st.UpsertOAuthClient(ctx, c); err != nil {
			return nil, err
		}
	}
	if err := st.PruneOAuthClients(ctx, keep, s.now()); err != nil {
		return nil, err
	}
	return s, nil
}

// authorizeParams are the validated query parameters of an authorize request.
type authorizeParams struct {
	client        *store.OAuthClient
	redirectURI   string
	codeChallenge string
	state         string
}

// HandleAuthorize serves GET /oauth/authorize: it validates the request
// fail-closed and renders the honest consent page.
func (s *Server) HandleAuthorize(w http.ResponseWriter, r *http.Request) {
	p, err := s.validateAuthorize(r.Context(), r.URL.Query())
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	g, err := s.granteeOf(r)
	if err != nil {
		s.refuseWithoutAccount(w, err)
		return
	}
	s.renderConsent(w, r, p, http.StatusOK, g, false)
}

func (s *Server) validateAuthorize(ctx context.Context, q url.Values) (*authorizeParams, error) {
	if q.Get("response_type") != "code" {
		return nil, errors.New("response_type must be code")
	}
	clientID := q.Get("client_id")
	if clientID == "" {
		return nil, errors.New("client_id is required")
	}
	// One message for both, so the answer does not reveal which client_ids exist.
	client, err := s.store.OAuthClientByID(ctx, clientID)
	redirectURI := q.Get("redirect_uri")
	if err != nil || !exactMatch(client.RedirectURIs, redirectURI) {
		return nil, errors.New("unknown client_id or redirect_uri")
	}
	if q.Get("code_challenge_method") != "S256" {
		return nil, errors.New("code_challenge_method must be S256")
	}
	if !validChallenge(q.Get("code_challenge")) {
		return nil, errors.New("code_challenge must be a base64url SHA-256 (43 chars)")
	}
	return &authorizeParams{
		client:        client,
		redirectURI:   redirectURI,
		codeChallenge: q.Get("code_challenge"),
		state:         q.Get("state"),
	}, nil
}

func exactMatch(registered []string, want string) bool {
	return slices.Contains(registered, want)
}

// HandleConsent serves POST /oauth/consent: on approval it creates the OAuth
// identity key, mints a 10-minute single-use code, and redirects.
func (s *Server) HandleConsent(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "unreadable form")
		return
	}
	p, err := s.validateAuthorize(r.Context(), r.PostForm)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", err.Error())
		return
	}
	if r.PostForm.Get("decision") == "cancel" {
		s.redirectToClient(w, r, p, "error", "access_denied")
		return
	}
	g, err := s.granteeOf(r)
	if err != nil {
		s.refuseWithoutAccount(w, err)
		return
	}
	if r.PostForm.Get("grantee") != g.ref(p.client) {
		s.renderConsent(w, r, p, http.StatusConflict, g, true)
		return
	}
	s.grant(w, r, p, g)
}

func (s *Server) refuseWithoutAccount(w http.ResponseWriter, err error) {
	s.logger.Error("consent: could not load the account", "error", err)
	s.writeError(w, http.StatusInternalServerError, "server_error", "could not load your account or your whitelist")
}

func (s *Server) grant(w http.ResponseWriter, r *http.Request, p *authorizeParams, g *grantee) {
	label := r.PostForm.Get("label")
	if label == "" {
		label = "oauth client " + p.client.ClientID
	}
	key, err := s.createKey(r.Context(), label, g, p.client)
	if err != nil {
		s.logger.Error("consent: create key", "error", err)
		s.writeError(w, http.StatusInternalServerError, "server_error", "could not create identity")
		return
	}
	code, err := s.mintCode(p, key.ID)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "server_error", "could not mint code")
		return
	}
	s.redirectToClient(w, r, p, "code", code)
}

func (s *Server) createKey(ctx context.Context, label string, g *grantee,
	client *store.OAuthClient) (*store.Key, error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(s.rand, raw); err != nil {
		return nil, err
	}
	key := &store.Key{
		ID:         "k_" + hex.EncodeToString(raw[:8]),
		Kind:       store.KeyKindOAuth,
		Label:      label,
		SecretHash: store.HashSecret("oauth-identity-" + hex.EncodeToString(raw)),
		Upstreams:  g.servers,
		CreatedAt:  s.now(),
	}
	if g.user != nil {
		key.UserID = &g.user.ID
	}
	if err := s.store.CreateOAuthKey(ctx, key, client); err != nil {
		return nil, err
	}
	return key, nil
}

// allowedUpstreamNames returns the global upstreams a user may use.
func allowedUpstreamNames(cfg *config.Config, username string) []string {
	var out []string
	for _, u := range cfg.Upstreams {
		if u.Allows(username) {
			out = append(out, u.Name)
		}
	}
	return out
}

func (s *Server) mintCode(p *authorizeParams, keyID string) (string, error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(s.rand, raw); err != nil {
		return "", err
	}
	code := hex.EncodeToString(raw)
	s.mu.Lock()
	for c, ac := range s.codes {
		if !s.now().Before(ac.expiresAt) {
			delete(s.codes, c)
		}
	}
	s.codes[code] = &authCode{
		revision:      p.client.PortalRevision,
		clientID:      p.client.ClientID,
		redirectURI:   p.redirectURI,
		codeChallenge: p.codeChallenge,
		keyID:         keyID,
		expiresAt:     s.now().Add(s.cfg.OAuth.AuthorizeCodeTTL),
	}
	s.mu.Unlock()
	return code, nil
}

// HandleToken serves POST /oauth/token (form-encoded). It verifies the code,
// PKCE S256, and redirect_uri, then issues a map_ access token.
func (s *Server) HandleToken(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "unreadable form")
		return
	}
	f := r.PostForm
	if f.Get("grant_type") != "authorization_code" {
		s.writeError(w, http.StatusBadRequest, "unsupported_grant_type", "grant_type must be authorization_code")
		return
	}
	if !validVerifier(f.Get("code_verifier")) {
		s.writeError(w, http.StatusBadRequest, "invalid_request", "code_verifier must be 43-128 unreserved chars")
		return
	}
	if f.Get("client_id") == "" { // some clients try the Authorization header first; the code must survive that
		s.writeError(w, http.StatusUnauthorized, "invalid_client", "client_id is required in the form")
		return
	}
	ac, ok := s.takeCode(f.Get("code"))
	if !ok {
		s.writeError(w, http.StatusBadRequest, "invalid_grant", "unknown, used, or expired code")
		return
	}
	if f.Get("client_id") != ac.clientID {
		s.writeError(w, http.StatusBadRequest, "invalid_grant", "client_id mismatch")
		return
	}
	if f.Get("redirect_uri") != ac.redirectURI {
		s.writeError(w, http.StatusBadRequest, "invalid_grant", "redirect_uri mismatch")
		return
	}
	if !verifyPKCE(f.Get("code_verifier"), ac.codeChallenge) {
		s.writeError(w, http.StatusBadRequest, "invalid_grant", "PKCE verification failed")
		return
	}
	s.respondWithToken(w, r, ac)
}

func (s *Server) respondWithToken(w http.ResponseWriter, r *http.Request, ac *authCode) {
	token, expires, err := s.issueToken(r.Context(), ac)
	if errors.Is(err, store.ErrNotFound) {
		s.writeError(w, http.StatusBadRequest, "invalid_grant", "grant is no longer active")
		return
	}
	if err != nil {
		s.logger.Error("token: issue", "error", err)
		s.writeError(w, http.StatusInternalServerError, "server_error", "could not issue token")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"access_token": token,
		"token_type":   "Bearer",
		"expires_in":   int64(time.Until(expires).Seconds()),
	})
}

// takeCode removes the code (single-use) and checks expiry.
func (s *Server) takeCode(code string) (*authCode, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	ac, ok := s.codes[code]
	delete(s.codes, code)
	if !ok || !s.now().Before(ac.expiresAt) {
		return nil, false
	}
	return ac, true
}

func validChallenge(c string) bool {
	b, err := base64.RawURLEncoding.Strict().DecodeString(c)
	return len(c) == challengeLen && err == nil && len(b) == sha256.Size
}

// validVerifier: RFC 7636 section 4.1, unreserved chars [A-Za-z0-9-._~].
func validVerifier(v string) bool {
	if len(v) < minVerifierLen || len(v) > maxVerifierLen {
		return false
	}
	for _, c := range v {
		if !isUnreserved(c) {
			return false
		}
	}
	return true
}

func isUnreserved(c rune) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || strings.ContainsRune("-._~", c)
}

func verifyPKCE(verifier, challenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:]) == challenge
}

func (s *Server) issueToken(ctx context.Context, ac *authCode) (string, time.Time, error) {
	raw := make([]byte, 32)
	if _, err := io.ReadFull(s.rand, raw); err != nil {
		return "", time.Time{}, err
	}
	token := identity.OAuthPrefix + hex.EncodeToString(raw)
	expires := s.now().Add(s.cfg.OAuth.TokenTTL)
	at := &store.AccessToken{
		TokenHash: store.HashSecret(token),
		KeyID:     ac.keyID,
		ClientID:  ac.clientID,
		ExpiresAt: expires,
		CreatedAt: s.now(),
	}
	if err := s.store.ExchangeOAuthCode(ctx, at, ac.revision); err != nil {
		return "", time.Time{}, err
	}
	return token, expires, nil
}

func (s *Server) writeError(w http.ResponseWriter, status int, code, desc string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": code, "error_description": desc})
}
