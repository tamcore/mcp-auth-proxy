package webui

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

// invitedParam names the invite whose link the admin page shows once.
const invitedParam = "invited"

// requireAdmin redirects non-admins to the portal.
func (ui *WebUI) requireAdmin(w http.ResponseWriter, r *http.Request) (*store.User, bool) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return nil, false
	}
	if !user.Admin {
		http.Redirect(w, r, "/", http.StatusFound)
		return nil, false
	}
	return user, true
}

func (ui *WebUI) handleAdmin(w http.ResponseWriter, r *http.Request) {
	admin, ok := ui.requireAdmin(w, r)
	if !ok {
		return
	}
	data := view.AdminData{Submission: newSubmission()}
	if result := r.URL.Query().Get(invitedParam); result != "" {
		ui.inviteResult(r, admin, result, &data)
	}
	ui.renderAdmin(w, r, admin, data)
}

// inviteResult fills in a new link once. A link that was replaced, used or
// already shown is not shown.
func (ui *WebUI) inviteResult(r *http.Request, admin *store.User, result string, data *view.AdminData) {
	token := ui.newInvites.take(result, admin.ID)
	user, err := ui.store.InviteUser(r.Context(), token, time.Now().UTC())
	if token == "" || err != nil {
		data.Notice = "This link cannot be shown again. If you did not hand it over, create a new one; " +
			"that makes the old link invalid."
		return
	}
	data.Invite = strings.TrimRight(ui.cfg.BaseURL, "/") + "/invite/" + token
	data.InviteFor, data.InviteResets = user.Username, user.PasswordHash != ""
}

func (ui *WebUI) handleAdminDisable(w http.ResponseWriter, r *http.Request) {
	admin, ok := ui.requireAdmin(w, r)
	if !ok {
		return
	}
	_ = r.ParseForm()
	id := r.PostForm.Get("id")
	disabled := r.PostForm.Get("disabled") == "1"
	if disabled && id == admin.ID {
		http.Error(w, "you cannot disable yourself", http.StatusBadRequest)
		return
	}
	if err := ui.store.SetUserDisabled(r.Context(), id, disabled); err != nil {
		if errors.Is(err, store.ErrLastAdmin) {
			http.Error(w, "the last enabled admin cannot be disabled", http.StatusBadRequest)
			return
		}
		http.Error(w, "could not update user", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, "/admin", http.StatusFound)
}

// handleAdminInvite mints a fresh invite link for a user. The page it
// redirects to shows the link once.
func (ui *WebUI) handleAdminInvite(w http.ResponseWriter, r *http.Request) {
	admin, ok := ui.requireAdmin(w, r)
	if !ok {
		return
	}
	_ = r.ParseForm()
	user, err := ui.store.UserByID(r.Context(), r.PostForm.Get("id"))
	if err != nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	submission := r.PostForm.Get(submissionField)
	if submission == "" {
		submission = newSubmission() // a script, not the admin form
	}
	result := "i_" + submissionHash("invite-submission", admin.ID, user.ID, submission)
	token, err := ui.store.CreateInviteOnce(r.Context(), result, user.ID, time.Now().UTC())
	if err != nil {
		ui.logger.Error("create invite", "user", user.Username, "error", err)
		http.Error(w, "could not create invite", http.StatusInternalServerError)
		return
	}
	if token != "" {
		ui.newInvites.put(result, newToken{token: token, userID: admin.ID})
	}
	http.Redirect(w, r, "/admin?"+url.Values{invitedParam: {result}}.Encode(), http.StatusSeeOther)
}

// renderAdmin adds the users and their activity to data and shows the page.
func (ui *WebUI) renderAdmin(w http.ResponseWriter, r *http.Request, admin *store.User, data view.AdminData) {
	users, err := ui.store.ListUsers(r.Context())
	if err != nil {
		http.Error(w, "could not list users", http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	stats, err := ui.store.ActivityStats(r.Context(), now, ui.auditSince(now))
	if err != nil {
		ui.logger.Error("activity stats", "error", err)
		http.Error(w, "could not load activity", http.StatusInternalServerError)
		return
	}
	activity := make(map[string]store.ActivityStat, len(stats.Users))
	for id, s := range stats.Users {
		activity[id] = *s
	}
	data.Users, data.Activity, data.Total = users, activity, stats.Total
	if ui.cfg.Audit.Enabled {
		data.Retention = retentionLabel(ui.cfg.Audit.Retention)
	}
	w.Header().Set("Cache-Control", "no-store") // invite links
	ui.pages.Render(w, http.StatusOK, "admin", page("Admin", admin, data))
}
