package upstream

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/scrub"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// clientIDFormKey is the OAuth form field name for the client id.
const clientIDFormKey = "client_id"

// ErrNoToken is returned when no stored token exists for an upstream.
var ErrNoToken = errors.New("upstream: no stored oauth token")

// authRoundTripper injects the stored bearer token, applies static headers, and
// on a 401 refreshes the token, persists the rotated set, and retries once.
type authRoundTripper struct {
	base   http.RoundTripper
	up     *Upstream
	header http.Header
}

// RoundTrip implements http.RoundTripper.
func (rt *authRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	token, err := rt.token(req.Context())
	if err != nil {
		return nil, err
	}
	resp, err := rt.send(req, token.AccessToken)
	if err != nil || resp.StatusCode != http.StatusUnauthorized || !rt.up.OAuth() {
		return resp, err
	}
	_ = resp.Body.Close()
	if err := rt.refresh(req.Context(), token); err != nil {
		return nil, err
	}
	if token, err = rt.token(req.Context()); err != nil {
		return nil, err
	}
	retry := req
	if req.GetBody != nil {
		body, err := req.GetBody()
		if err != nil {
			return nil, err
		}
		retry = req.Clone(req.Context())
		retry.Body = body
	}
	return rt.send(retry, token.AccessToken)
}

// token returns the stored token set, or an empty one for an upstream without
// oauth config or without a linked token.
func (rt *authRoundTripper) token(ctx context.Context) (*store.UpstreamToken, error) {
	if !rt.up.OAuth() {
		return &store.UpstreamToken{}, nil
	}
	token, err := rt.currentToken(ctx)
	if errors.Is(err, ErrNoToken) {
		token, err = &store.UpstreamToken{}, nil
	}
	if err != nil {
		return nil, err
	}
	return token, rt.up.checkPin(ctx, token.Link())
}

func (rt *authRoundTripper) send(req *http.Request, token string) (*http.Response, error) {
	clone := req.Clone(req.Context())
	for k, vs := range rt.header {
		for _, v := range vs {
			clone.Header.Add(k, v)
		}
	}
	if token != "" {
		clone.Header.Set("Authorization", "Bearer "+token)
	}
	cs, _ := req.Context().Value(callStatusKey{}).(*callStatus)
	if cs != nil && cs.beforeSend != nil && req.Method == http.MethodPost {
		if err := cs.beforeSend(); err != nil && !cancellationNotice(req) {
			if clone.Body != nil {
				_ = clone.Body.Close()
			}
			return nil, err
		}
	}
	resp, err := rt.base.RoundTrip(clone)
	if err == nil {
		noteStatus(req, resp.StatusCode)
	}
	if err == nil && (resp.StatusCode/100 != 2 || !isEventStream(resp.Header.Get("Content-Type"))) {
		// One JSON-RPC answer. In a stream, MaxEventSize caps each event.
		resp.Body = http.MaxBytesReader(nil, resp.Body, maxResponseBytes)
	}
	return resp, err
}

// The SDK reuses the call's context for cancellation, even when the grant
// has since expired. Older peers have no Mcp-Method header. Only inspect a
// copy of the message on refusal and allow just this notification through.
func cancellationNotice(req *http.Request) bool {
	if req.GetBody == nil {
		return false
	}
	body, err := req.GetBody()
	if err != nil {
		return false
	}
	defer func() { _ = body.Close() }()
	var msg struct{ Method string }
	return json.NewDecoder(body).Decode(&msg) == nil && msg.Method == "notifications/cancelled"
}

// isEventStream reports an SSE answer; media types compare case-insensitively.
func isEventStream(contentType string) bool {
	mt, _, err := mime.ParseMediaType(contentType)
	return err == nil && mt == "text/event-stream"
}

func (rt *authRoundTripper) currentToken(ctx context.Context) (*store.UpstreamToken, error) {
	tok, err := rt.up.storedToken(ctx)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrNoToken
		}
		return nil, err
	}
	if tok.ExpiresAt != nil && time.Now().After(tok.ExpiresAt.Add(-30*time.Second)) && tok.RefreshToken != "" {
		if err := rt.refresh(ctx, tok); err != nil {
			rt.up.logger.Warn("upstream token refresh failed", "upstream", rt.up.cfg.Name, "error", scrub.Error(err))
		}
		tok2, err2 := rt.up.storedToken(ctx)
		if errors.Is(err2, store.ErrNotFound) { // unlinked meanwhile
			return nil, ErrNoToken
		}
		if err2 != nil { // the old token can belong to a link that is gone
			return nil, err2
		}
		return tok2, nil
	}
	return tok, nil
}

// refreshTimeout bounds one token refresh, independent of the request that
// started it.
const refreshTimeout = 30 * time.Second

// refresh exchanges the refresh token for a new set and stores it. The caller
// waits only until ctx ends, but a started exchange goes on: the server may
// have replaced the refresh token already.
func (rt *authRoundTripper) refresh(ctx context.Context, failed *store.UpstreamToken) error {
	done := make(chan error, 1)
	go func() { done <- rt.rotate(ctx, failed) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return fmt.Errorf("upstream: token refresh: %w", ctx.Err())
	}
}

// rotate does nothing if the stored token set is no longer the one that failed:
// then another request already rotated it, and the old refresh token may be
// spent.
func (rt *authRoundTripper) rotate(ctx context.Context, failed *store.UpstreamToken) error {
	lock := rt.up.store.TokenRefreshLock(rt.up.cfg.Name, rt.up.owner)
	lock.Lock()
	defer lock.Unlock()
	if err := ctx.Err(); err != nil {
		return err // nobody waits, and nothing was sent
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), cmp.Or(rt.up.refreshTimeout, refreshTimeout))
	defer cancel()
	cfg := rt.up.cfg.OAuth
	if cfg == nil {
		return errors.New("upstream: oauth not configured")
	}
	tok, err := rt.up.storedToken(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNoToken
	}
	if err != nil {
		return err
	}
	if !sameTokens(tok, failed) {
		return nil
	}
	if tok.RefreshToken == "" {
		return ErrNoToken
	}
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {tok.RefreshToken},
	}
	form.Set(clientIDFormKey, cfg.ClientID)
	setResource(form, cfg.Resource)
	newTok, err := exchangeToken(ctx, rt.up.httpc, cfg.TokenURL, form)
	if err != nil {
		return err
	}
	if newTok.RefreshToken == "" {
		newTok.RefreshToken = tok.RefreshToken // rotation optional; keep old
	}
	newTok.Upstream = rt.up.cfg.Name
	newTok.UserID, newTok.Server = rt.up.owner, rt.up.cfg.TokenServer()
	if err := rt.up.store.ReplaceUpstreamToken(ctx, tok, newTok); !errors.Is(err, store.ErrNotFound) {
		return err
	}
	return errors.New("upstream: the link changed during the token refresh")
}

// sameTokens compares all values of two token sets. A server may keep the access
// token when it renews the rest.
func sameTokens(a, b *store.UpstreamToken) bool {
	if a.ExpiresAt == nil || b.ExpiresAt == nil {
		if a.ExpiresAt != b.ExpiresAt {
			return false
		}
	} else if !a.ExpiresAt.Equal(*b.ExpiresAt) {
		return false
	}
	return a.Server == b.Server && a.AccessToken == b.AccessToken &&
		a.RefreshToken == b.RefreshToken && a.UpdatedAt.Equal(b.UpdatedAt)
}

// tokenResponse is the OAuth2 token endpoint response.
type tokenResponse struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
}

// exchangeToken posts a form to a token endpoint and normalizes the result.
func exchangeToken(ctx context.Context, hc *http.Client, tokenURL string,
	form url.Values) (*store.UpstreamToken, error) {
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upstream: token request: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upstream: token endpoint: %w", scrub.StatusError(resp.StatusCode))
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return nil, fmt.Errorf("upstream: decode token response: %w", err)
	}
	if tr.AccessToken == "" {
		return nil, errors.New("upstream: token endpoint returned no access_token")
	}
	tok := &store.UpstreamToken{AccessToken: tr.AccessToken, RefreshToken: tr.RefreshToken}
	if tr.ExpiresIn > 0 {
		et := time.Now().UTC().Add(time.Duration(tr.ExpiresIn) * time.Second)
		tok.ExpiresAt = &et
	}
	return tok, nil
}

// pkcePair is a PKCE S256 verifier/challenge pair.
type pkcePair struct {
	verifier  string
	challenge string
}

func newPKCE() (pkcePair, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return pkcePair{}, err
	}
	verifier := base64.RawURLEncoding.EncodeToString(b)
	sum := sha256.Sum256([]byte(verifier))
	return pkcePair{verifier: verifier, challenge: base64.RawURLEncoding.EncodeToString(sum[:])}, nil
}
