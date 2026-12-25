// Package webui is the multi-user web interface: username+password login with
// a signed session cookie, and a portal where a logged-in user manages their
// API keys, their own upstream MCP servers, and sees their audit log.
package webui

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// SessionCookie is the name of the signed login cookie.
const SessionCookie = "mcp_proxy_session"

// sessionTTL is how long a web login stays valid.
const sessionTTL = 24 * time.Hour

// Sessions signs and verifies login cookies. The cookie value is
// base64(username).expiryUnix.state.hex(hmac-sha256(secret, payload)); see state.
type Sessions struct {
	secret []byte
	now    func() time.Time
	secure bool
}

// NewSessions builds the cookie signer.
func NewSessions(secret []byte, now func() time.Time) *Sessions {
	if now == nil {
		now = func() time.Time { return time.Now().UTC() }
	}
	return &Sessions{secret: secret, now: now}
}

func (s *Sessions) sign(payload string) string {
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(payload))
	return hex.EncodeToString(mac.Sum(nil))
}

// state binds a login to the password and the session cutoff that the user had
// when it began: a change of either one ends it, even if the login completes
// after the change.
func (s *Sessions) state(user *store.User) string {
	since := ""
	if user.SessionsSince != nil {
		since = store.FormatTime(*user.SessionsSince)
	}
	return s.sign("state\x00" + user.PasswordHash + "\x00" + since)[:32]
}

// IssueFor creates a login cookie for user, as it was when the credentials were
// checked. The cookie is never older than the user's session cutoff, so a login
// right after a password change holds.
func (s *Sessions) IssueFor(user *store.User) string {
	t := s.now()
	if user.SessionsSince != nil && t.Before(*user.SessionsSince) {
		t = *user.SessionsSince
	}
	name := base64.RawURLEncoding.EncodeToString([]byte(user.Username))
	payload := name + "." + strconv.FormatInt(t.Add(sessionTTL).Unix(), 10) + "." + s.state(user)
	return payload + "." + s.sign(payload)
}

// verifiedLogin is the content of a cookie with a valid signature.
type verifiedLogin struct {
	username, state string
	issued          int64 // expiry minus the TTL
}

// verify checks the signature and the expiry. The login is valid only if its
// state is still that of the user.
func (s *Sessions) verify(value string) (verifiedLogin, bool) {
	parts := strings.Split(value, ".")
	if len(parts) != 4 {
		return verifiedLogin{}, false
	}
	payload := strings.Join(parts[:3], ".")
	if !hmac.Equal([]byte(s.sign(payload)), []byte(parts[3])) {
		return verifiedLogin{}, false
	}
	expiry, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || s.now().Unix() > expiry {
		return verifiedLogin{}, false
	}
	name, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return verifiedLogin{}, false
	}
	return verifiedLogin{username: string(name), state: parts[2], issued: expiry - int64(sessionTTL/time.Second)}, true
}

// errSignedOut means that the request has no valid login. Any other error of
// lookup says nothing about the login.
var errSignedOut = errors.New("signed out")

// lookup resolves the request's session cookie to a store user.
func (s *Sessions) lookup(r *http.Request, st *store.Store) (*store.User, error) {
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		return nil, errSignedOut
	}
	return s.resolve(r.Context(), c.Value, st)
}

// resolve returns the user of a cookie value whose login is still valid.
func (s *Sessions) resolve(ctx context.Context, value string, st *store.Store) (*store.User, error) {
	login, ok := s.verify(value)
	if !ok {
		return nil, errSignedOut
	}
	u, err := st.UserByName(ctx, login.username)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errSignedOut
	}
	if err != nil {
		return nil, err
	}
	if u.Disabled || login.state != s.state(u) || u.SessionsSince != nil && login.issued < u.SessionsSince.Unix() {
		return nil, errSignedOut
	}
	return u, nil
}

// User resolves the request's session cookie to a store user.
func (s *Sessions) User(r *http.Request, st *store.Store) (*store.User, bool) {
	u, err := s.lookup(r, st)
	return u, err == nil
}

// View identifies the login behind the request, so that a page can tell whether
// a later answer still belongs to it. It is not a credential and does not
// reveal the cookie.
func (s *Sessions) View(r *http.Request) string {
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		return ""
	}
	return s.sign("view\x00" + c.Value)[:32]
}

// Set writes the login cookie.
func (s *Sessions) Set(w http.ResponseWriter, value string) {
	http.SetCookie(w, &http.Cookie{
		Name:     SessionCookie,
		Value:    value,
		Path:     "/",
		Expires:  time.Now().Add(sessionTTL),
		HttpOnly: true,
		Secure:   s.secure,
		SameSite: http.SameSiteLaxMode,
	})
}

// Clear expires the login cookie.
func (s *Sessions) Clear(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
		Secure: s.secure})
}

// Require redirects unauthenticated browser requests to /login. If the login
// cannot be checked, it asks to try again and keeps the login.
func (s *Sessions) Require(w http.ResponseWriter, r *http.Request, st *store.Store) (*store.User, bool) {
	u, err := s.lookup(r, st)
	if err != nil && !errors.Is(err, errSignedOut) {
		http.Error(w, "could not check your login, try again", http.StatusServiceUnavailable)
		return nil, false
	}
	if err != nil {
		target := LoginURL(r.URL.RequestURI(), false)
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			target = LoginURL("/", true) // form actions have no GET page
		}
		http.Redirect(w, r, target, http.StatusFound)
		return nil, false
	}
	return u, true
}
