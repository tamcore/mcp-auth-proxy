package webui

import (
	"cmp"
	"encoding/base64"
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/scrub"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

const (
	minPasswordLen   = 8
	maxPasswordBytes = 72 // bcrypt rejects longer passwords
	settingsPath     = "/settings"
)

func (ui *WebUI) handleSettings(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	ui.renderSettings(w, r, user, http.StatusOK, "", r.URL.Query().Get("done"))
}

// settingsFlash maps a ?done= value to its banner; unknown values show none.
func settingsFlash(done string) string {
	return map[string]string{
		"password":       "Password changed. Your other browser sessions are logged out.",
		"passkey":        "Passkey added.",
		"passkey-delete": "Passkey removed.",
		"notify":         "Push target saved. A test push was sent.",
		"device":         "This device now gets notifications. A test push was sent.",
	}[done]
}

// renderSettings shows password, passkeys and push target with an optional
// error or success banner.
func (ui *WebUI) renderSettings(w http.ResponseWriter, r *http.Request, user *store.User,
	status int, errMsg, done string) {
	d := view.SettingsData{Error: errMsg, Flash: settingsFlash(done), PasskeysEnabled: ui.webauthn != nil}
	n, err := ui.store.GetUserNotify(r.Context(), user.ID)
	switch {
	case err == nil:
		d.NotifyURL, d.NotifyTopic, d.NotifyHasToken = n.URL, n.Topic, n.Token != ""
		d.NotifyServer = scrub.URL(n.URL)
	case !errors.Is(err, store.ErrNotFound):
		ui.logger.Error("load push target", "user", user.Username, "error", err)
	}
	d.FormURL, d.FormTopic = cmp.Or(d.NotifyURL, "https://ntfy.sh"), d.NotifyTopic
	if r.Method == http.MethodPost && r.PostForm.Has(urlField) { // a refused push target: keep the input
		d.FormURL, d.FormTopic = repeatableServerURL(r.PostForm.Get(urlField)), r.PostForm.Get("topic")
		d.FormTokenMode = r.PostForm.Get(tokenModeField)
	}
	d.FormTokenMode = tokenModeOr(d.FormTokenMode, d.NotifyHasToken)
	pks, err := ui.store.ListPasskeys(r.Context(), user.ID)
	if err != nil {
		ui.logger.Error("list passkeys", "user", user.Username, "error", err)
	}
	for _, p := range pks {
		d.Passkeys = append(d.Passkeys, view.PasskeyView{
			ID: base64.RawURLEncoding.EncodeToString(p.ID), Name: p.Name, Created: p.CreatedAt, LastUsed: p.LastUsedAt,
		})
	}
	if done == "password" && len(d.Passkeys) > 0 {
		d.Flash += " Your passkeys still log in; delete those that you do not trust."
	}
	ui.pushDevices(r, user, &d)
	ui.pages.Render(w, status, "settings", page("Settings", user, d))
}

// repeatableServerURL returns the entered address, or nothing if it has a part
// that can carry a credential and that a push target cannot have anyway.
func repeatableServerURL(entered string) string {
	u, err := url.Parse(strings.TrimSpace(entered))
	if err != nil || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	return entered
}

// refusedPassword says why a new password is not accepted; empty if it is.
func refusedPassword(pw, again string) string {
	switch {
	case len(pw) < minPasswordLen:
		return "The new password must have at least 8 characters."
	case len(pw) > maxPasswordBytes:
		return "The new password must have at most 72 bytes."
	case pw != again:
		return "The new passwords do not match."
	}
	return ""
}

// handlePasswordChange sets a new password after checking the current one and
// logs out every other browser session of the user.
func (ui *WebUI) handlePasswordChange(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "unreadable form", http.StatusBadRequest)
		return
	}
	pw := r.PostForm.Get("password")
	status, msg := ui.confirmPassword(r, user, r.PostForm.Get("current"))
	switch {
	case status == http.StatusServiceUnavailable:
		http.Error(w, msg, status)
		return
	case status != http.StatusOK:
		ui.renderSettings(w, r, user, status, msg, "")
		return
	}
	if msg := refusedPassword(pw, r.PostForm.Get("password2")); msg != "" {
		ui.renderSettings(w, r, user, http.StatusBadRequest, msg, "")
		return
	}
	// Cookies carry whole seconds: the cutoff is the next second or later.
	cutoff := time.Unix(time.Now().Unix()+1, 0).UTC()
	hash, busy, err := ui.hashPassword(r.Context(), pw)
	if busy {
		http.Error(w, "busy, try again", http.StatusServiceUnavailable)
		return
	}
	if err == nil {
		cutoff, err = ui.store.SetUserPassword(r.Context(), user, hash, cutoff)
	}
	if errors.Is(err, store.ErrNotFound) { // changed since this request began
		ui.renderSettings(w, r, user, http.StatusBadRequest, "The current password is wrong.", "")
		return
	}
	if err != nil {
		ui.logger.Error("change password", "user", user.Username, "error", err)
		http.Error(w, "could not change password", http.StatusInternalServerError)
		return
	}
	ui.logger.Info("password changed", "user", user.Username)
	changed := *user
	changed.PasswordHash, changed.SessionsSince = hash, &cutoff
	ui.sessions.logIn(w, &changed, ui.sessions.IssueFor(&changed))
	http.Redirect(w, r, "/settings?done=password", http.StatusSeeOther)
}
