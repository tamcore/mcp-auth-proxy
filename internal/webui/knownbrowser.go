package webui

import (
	"crypto/hmac"
	"crypto/rand"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/clientip"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	// browserCookie marks a browser that logged in before. It only gives the
	// browser its own login limit; it does not log anybody in.
	browserCookie = "mcp_proxy_browser"
	browserTTL    = 180 * 24 * time.Hour
)

// browserMark is bound to the password, so it ends with a password change.
// expiry is in Unix seconds.
func (s *Sessions) browserMark(user *store.User, id, expiry string) string {
	return s.sign("browser\x00" + id + "\x00" + expiry + "\x00" + user.ID + "\x00" + user.PasswordHash)
}

// logIn sets the session cookie and marks the browser as known for user.
func (s *Sessions) logIn(w http.ResponseWriter, user *store.User, session string) {
	s.Set(w, session)
	id, expiry := rand.Text(), strconv.FormatInt(s.now().Add(browserTTL).Unix(), 10)
	value := id + "." + expiry + "." + s.browserMark(user, id, expiry)
	http.SetCookie(w, &http.Cookie{Name: browserCookie, Value: value, Path: "/login",
		MaxAge: int(browserTTL / time.Second), HttpOnly: true, Secure: s.secure, SameSite: http.SameSiteStrictMode})
}

// knownBrowser returns the ID of a browser in which user logged in within
// browserTTL. user is nil for an unknown name.
func (s *Sessions) knownBrowser(r *http.Request, user *store.User) (string, bool) {
	c, err := r.Cookie(browserCookie)
	if err != nil || user == nil {
		return "", false
	}
	parts := strings.Split(c.Value, ".")
	if len(parts) != 3 || !hmac.Equal([]byte(parts[2]), []byte(s.browserMark(user, parts[0], parts[1]))) {
		return "", false
	}
	expiry, err := strconv.ParseInt(parts[1], 10, 64)
	return parts[0], err == nil && s.now().Unix() < expiry
}

// loginSource says where a login attempt for user comes from.
func (ui *WebUI) loginSource(r *http.Request, user *store.User) (from string, known bool) {
	if id, ok := ui.sessions.knownBrowser(r, user); ok {
		return "browser " + id, true
	}
	return addressSource(clientip.FromRequest(r, ui.cfg.TrustedProxies)), false
}
