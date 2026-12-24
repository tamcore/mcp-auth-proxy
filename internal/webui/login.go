package webui

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

const tooManyLogins = "Too many failed logins. Try again in a minute, use a passkey, " +
	"or use a browser in which you logged in before."

func (ui *WebUI) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if _, ok := ui.sessions.User(r, ui.store); ok {
		http.Redirect(w, r, "/", http.StatusFound)
		return
	}
	q := r.URL.Query()
	ui.pages.Render(w, http.StatusOK, "login", page("Log in", nil, view.LoginData{
		Next: safeNext(q.Get("next")), Expired: q.Has("expired"), Passkeys: ui.webauthn != nil,
	}))
}

// LoginURL is the login page that returns to the local request URI next.
// expired explains that a form was not submitted because the session ended.
func LoginURL(next string, expired bool) string {
	q := url.Values{"next": {next}}
	if expired {
		q.Set("expired", "1")
	}
	return "/login?" + q.Encode()
}

func (ui *WebUI) handleLogin(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil {
		http.Error(w, "unreadable form", http.StatusBadRequest)
		return
	}
	username := r.PostForm.Get("username")
	password := r.PostForm.Get("password")
	user, err := ui.store.UserByName(r.Context(), username)
	from, known := ui.loginSource(r, user)
	wait, ok := ui.logins.attempt(username, from, known)
	if !ok {
		ui.logger.Warn("login refused: too many failures", "user", limiterKey(username), "remote", r.RemoteAddr)
		ui.loginFailed(w, r, http.StatusTooManyRequests, tooManyLogins)
		return
	}
	if !waitForLogin(r.Context(), wait) {
		http.Error(w, "request cancelled", http.StatusServiceUnavailable)
		return
	}
	hash := ""
	if err == nil {
		hash = user.PasswordHash
	}
	ok, checked := ui.checkPassword(r.Context(), hash, password)
	if !checked {
		http.Error(w, "request cancelled", http.StatusServiceUnavailable)
		return
	}
	if err == nil && user.Disabled {
		ui.logger.Warn("login refused: user disabled", "user", limiterKey(username), "remote", r.RemoteAddr)
	} else if !ok {
		ui.logger.Warn("failed login", "user", limiterKey(username), "remote", r.RemoteAddr)
	}
	if !ok || user.Disabled {
		ui.loginFailed(w, r, http.StatusUnauthorized, "Wrong username or password.")
		return
	}
	session, ok := ui.completeLogin(w, r, user)
	if !ok {
		return
	}
	ui.logins.success(username, from, known)
	ui.logger.Info("login ok", "user", user.Username, "remote", r.RemoteAddr)
	ui.sessions.logIn(w, user, session)
	http.Redirect(w, r, safeNext(r.PostForm.Get("next")), http.StatusFound)
}

// completeLogin issues a session, or answers the request if the account changed
// since user was read, for example while the password check waited for a slot.
func (ui *WebUI) completeLogin(w http.ResponseWriter, r *http.Request, user *store.User) (string, bool) {
	session := ui.sessions.IssueFor(user)
	_, err := ui.sessions.resolve(r.Context(), session, ui.store)
	switch {
	case errors.Is(err, errSignedOut):
		ui.logger.Warn("login refused: account changed during the login", "user", user.Username, "remote", r.RemoteAddr)
		ui.loginFailed(w, r, http.StatusUnauthorized, "Wrong username or password.")
	case err != nil:
		ui.logger.Error("login: check the account again", "user", user.Username, "error", err)
		http.Error(w, "could not check your login, try again", http.StatusServiceUnavailable)
	}
	return session, err == nil
}

// checkPassword runs bcrypt in one of maxPasswordChecks slots, so a login flood
// cannot use all CPUs; checked is false when ctx ends while waiting.
func (ui *WebUI) checkPassword(ctx context.Context, hash, password string) (ok, checked bool) {
	checked = ui.bcryptSlot(ctx, func() { ok = store.CheckPassword(hash, password) })
	return ok && checked, checked
}

// bcryptSlot runs f in one of the password-check slots; false if ctx ended
// before a slot was free.
func (ui *WebUI) bcryptSlot(ctx context.Context, f func()) bool {
	select {
	case ui.passwordChecks <- struct{}{}:
	case <-ctx.Done():
		return false
	}
	defer func() { <-ui.passwordChecks }()
	f()
	return true
}

// hashPassword hashes in a password-check slot; busy reports a timeout.
func (ui *WebUI) hashPassword(ctx context.Context, pw string) (hash string, busy bool, err error) {
	if !ui.bcryptSlot(ctx, func() { hash, err = store.HashPassword(pw) }) {
		return "", true, nil
	}
	return hash, false, err
}

func (ui *WebUI) loginFailed(w http.ResponseWriter, r *http.Request, status int, msg string) {
	ui.pages.Render(w, status, "login", page("Log in", nil, view.LoginData{
		Next:  safeNext(r.PostForm.Get("next")),
		Error: msg, Passkeys: ui.webauthn != nil,
	}))
}

// handleLogout ends every web session of the user: the cookie is stateless, so
// a copied cookie would otherwise stay valid until it expires.
func (ui *WebUI) handleLogout(w http.ResponseWriter, r *http.Request) {
	if user, ok := ui.sessions.User(r, ui.store); ok {
		cutoff := time.Unix(ui.sessions.now().Unix()+1, 0).UTC() // cookies carry whole seconds
		if err := ui.store.SetSessionsSince(r.Context(), user.ID, cutoff); err != nil {
			ui.logger.Error("logout: end sessions", "user", user.Username, "error", err)
			ui.sessions.Clear(w)
			http.Error(w, "could not log out other sessions; try again", http.StatusInternalServerError)
			return
		}
	}
	ui.sessions.Clear(w)
	http.Redirect(w, r, "/login", http.StatusFound)
}

// safeNext keeps post-login redirects on this site: only absolute paths, never
// scheme-relative ("//host"). Browsers read a backslash as a slash and drop
// some control characters, so a path with either is refused.
func safeNext(next string) string {
	if !strings.HasPrefix(next, "/") || strings.HasPrefix(next, "//") ||
		strings.Contains(next, "\\") || strings.ContainsFunc(next, unicode.IsControl) {
		return "/"
	}
	return next
}
