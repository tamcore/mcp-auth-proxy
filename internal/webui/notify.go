package webui

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/ntfy"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

// Approvals is what the portal needs from the gate to show pending requests.
type Approvals interface {
	PendingCode(id string) (string, bool)
	ApproveURL(id string) string
	DenyURL(id string) string
	Authorize(ctx context.Context, key *store.Key, until time.Time) (time.Time, error)
}

// Choices for the access token when a push target is saved.
const (
	tokenModeField = "token_mode"
	tokenKeep      = "keep"
	tokenReplace   = "replace"
	tokenClear     = "clear"
	urlField       = "url"
)

var (
	errTokenOtherServer = errors.New("the saved access token belongs to another server; " +
		"enter a token for this one or choose no token")
	errTokenMissing    = errors.New("enter the new access token, or choose another option")
	errTokenUnexpected = errors.New("an access token was entered, but the option to use it is not selected")
	errTokenNoSaved    = errors.New("there is no saved push target to keep the access token of")
	errTokenMode       = errors.New("unknown access token option")
)

// chooseNotifyToken returns the token to test and save. A saved token is only
// ever used for the server it was saved for. prev is nil without a target.
func chooseNotifyToken(mode, entered, server string, prev *store.UserNotify) (string, error) {
	if mode == "" { // a script without the option: as entered, else what is saved
		mode = tokenClear
		if entered != "" {
			mode = tokenReplace
		} else if prev != nil && prev.Token != "" {
			mode = tokenKeep
		}
	}
	switch {
	case mode == tokenReplace && entered == "":
		return "", errTokenMissing
	case mode == tokenReplace:
		return entered, nil
	case entered != "":
		return "", errTokenUnexpected
	case mode == tokenClear:
		return "", nil
	case mode != tokenKeep:
		return "", errTokenMode
	case prev == nil:
		return "", errTokenNoSaved
	case !ntfy.SameServer(server, prev.URL):
		return "", errTokenOtherServer
	}
	return prev.Token, nil
}

// handleNotifySave tests a push target and then stores it; until the test
// passes, the saved one stays in use. A blank topic keeps the saved one on the
// same server.
func (ui *WebUI) handleNotifySave(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "unreadable form", http.StatusBadRequest)
		return
	}
	prev, err := ui.store.GetUserNotify(r.Context(), user.ID)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		ui.logger.Error("load push target", "user", user.Username, "error", err)
		http.Error(w, "could not load push target", http.StatusInternalServerError)
		return
	}
	server, topic := r.PostForm.Get(urlField), strings.TrimSpace(r.PostForm.Get("topic"))
	if topic == "" && prev != nil && ntfy.SameServer(server, prev.URL) {
		topic = prev.Topic
	}
	entered := strings.TrimSpace(r.PostForm.Get("token"))
	token, err := chooseNotifyToken(r.PostForm.Get(tokenModeField), entered, server, prev)
	base := ""
	if err == nil {
		base, err = ntfy.Validate(r.Context(), ui.ntfy, server, topic, token)
	}
	if err != nil {
		ui.renderSettings(w, r, user, http.StatusBadRequest, notifyError(err, prev), "")
		return
	}
	n := &store.UserNotify{UserID: user.ID, URL: base, Topic: topic, Token: token}
	if err := ui.store.SaveUserNotify(r.Context(), n); err != nil {
		ui.logger.Error("save push target", "user", user.Username, "error", err)
		http.Error(w, "could not save push target", http.StatusInternalServerError)
		return
	}
	ui.logger.Info("push target saved", "user", user.Username, "url", base)
	http.Redirect(w, r, "/settings?done=notify", http.StatusSeeOther)
}

// tokenModeOr returns the option to preselect: mode if the form offers it, else
// to keep a saved token or to use none.
func tokenModeOr(mode string, hasToken bool) string {
	switch {
	case mode == tokenReplace, mode == tokenClear, mode == tokenKeep && hasToken:
		return mode
	case hasToken:
		return tokenKeep
	}
	return tokenClear
}

func notifyError(err error, prev *store.UserNotify) string {
	msg := "Push target not saved: " + err.Error() + "."
	if prev != nil {
		msg += " Your saved push target is still in use."
	}
	return msg
}

func (ui *WebUI) handleNotifyDelete(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	if err := ui.store.DeleteUserNotify(r.Context(), user.ID); err != nil {
		http.Error(w, "could not remove push target", http.StatusInternalServerError)
		return
	}
	ui.logger.Info("push target removed", "user", user.Username)
	http.Redirect(w, r, "/settings", http.StatusSeeOther)
}

// handlePendingIDs lets the portal poll for new or resolved requests. It
// answers a signed-out browser with 401, because the script that asks could not
// tell a redirect to the login page from another failure.
func (ui *WebUI) handlePendingIDs(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	user, err := ui.sessions.lookup(r, ui.store)
	if errors.Is(err, errSignedOut) {
		writeJSON(w, http.StatusUnauthorized, map[string]string{errorField: "signed out"})
		return
	}
	if err != nil {
		ui.logger.Error("check login for the pending list", "error", err)
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{errorField: "could not check the login"})
		return
	}
	pending, err := ui.store.PendingChallengesForUser(r.Context(), user.ID, time.Now().UTC())
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{errorField: "could not list requests"})
		return
	}
	ids := make([]string, 0, len(pending))
	for _, p := range pending {
		ids = append(ids, p.ID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"ids": ids, "view": ui.sessions.View(r)})
}

// notifyAndPending fills the push target status and the pending requests.
func (ui *WebUI) notifyAndPending(r *http.Request, user *store.User, d *view.PortalData) {
	if _, err := ui.store.GetUserNotify(r.Context(), user.ID); errors.Is(err, store.ErrNotFound) {
		d.NoPushTarget = true
	}
	if ui.approvals == nil {
		return
	}
	pending, err := ui.store.PendingChallengesForUser(r.Context(), user.ID, time.Now().UTC())
	if err != nil {
		ui.logger.Error("list pending requests", "user", user.Username, "error", err)
		return
	}
	keys := make(map[string]view.Key, len(d.Keys))
	for _, k := range d.Keys {
		keys[k.ID] = k
	}
	for _, p := range pending {
		code, _ := ui.approvals.PendingCode(p.ID)
		d.Pending = append(d.Pending, view.Pending{
			ID: p.ID, Key: p.KeyLabel, KeyRef: keys[p.KeyID].Ref, SessionTTL: keys[p.KeyID].SessionTTL,
			Tool: p.ToolName, Expires: p.ExpiresAt, Code: code,
			ApproveURL: ui.approvals.ApproveURL(p.ID), DenyURL: ui.approvals.DenyURL(p.ID),
		})
	}
}
