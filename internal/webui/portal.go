package webui

import (
	"errors"
	"net/http"
	"net/url"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// allowedUpstreams returns the global config upstreams the user may use.
func (ui *WebUI) allowedUpstreams(username string) []config.UpstreamConfig {
	var out []config.UpstreamConfig
	for _, u := range ui.cfg.Upstreams {
		if u.Allows(username) {
			out = append(out, u)
		}
	}
	return out
}

// ownUpstreamNames returns the names of the user's database upstreams.
func (ui *WebUI) ownUpstreams(r *http.Request, userID string) []*store.UserUpstream {
	ups, err := ui.store.ListUserUpstreams(r.Context(), userID)
	if err != nil {
		ui.logger.Error("list user upstreams", "error", err)
		return nil
	}
	return ups
}

func (ui *WebUI) ownKeys(r *http.Request, userID string) []*store.Key {
	keys, err := ui.store.KeysOfUser(r.Context(), userID)
	if err != nil {
		ui.logger.Error("list keys", "error", err)
		return nil
	}
	return keys
}

func (ui *WebUI) handlePortal(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	created, token := r.URL.Query().Get(createdParam), ""
	if created != "" {
		token = ui.newTokens.take(created, user.ID)
		if k, err := ui.store.KeyByID(r.Context(), created); err != nil || k.Revoked() {
			token = "" // revoked or removed before the result was opened
		}
	}
	ui.renderPortal(w, r, user, http.StatusOK, view.PortalData{NewToken: token})
}

// refuseForm shows the portal again with the error at its field. The values are
// repeated in the page, so they must not have a secret.
func (ui *WebUI) refuseForm(w http.ResponseWriter, r *http.Request, user *store.User,
	form, id string, invalid fieldError, values url.Values) {
	ui.renderPortal(w, r, user, http.StatusBadRequest, view.PortalData{Form: view.FormState{
		Name: form, ID: id, Field: invalid.field, Message: invalid.message, Values: values}})
}

// renderPortal shows the portal with a new token, an error or a refused form
// from the result.
func (ui *WebUI) renderPortal(w http.ResponseWriter, r *http.Request, user *store.User,
	status int, result view.PortalData) {
	globals, own := ui.allowedUpstreams(user.Username), ui.ownUpstreams(r, user.ID)
	linked, err := ui.store.LinkedUpstreams(r.Context(), user.ID)
	if err != nil {
		ui.logger.Error("list linked upstreams", "error", err)
	}
	data := portalData(globals, own, ui.ownKeys(r, user.ID), ui.cfg,
		result.NewToken, linked, user.Admin)
	data.Error, data.Form = result.Error, result.Form
	data.Submission = newSubmission()
	data.View = ui.sessions.View(r)
	if created := r.URL.Query().Get(createdParam); created != "" && result.NewToken == "" {
		data.Notice = spentForm(data.Keys, created)
	}
	servers := upstream.Resolve(globals, own, user, linked)
	ui.notifyAndPending(r, user, servers, &data)
	rules, err := ui.store.ListToolRules(r.Context(), user.ID)
	if err != nil {
		ui.logger.Error("list tool rules", "error", err)
	}
	markWhitelisted(data.Keys, rules, servers)
	now := time.Now().UTC()
	sessions, err := ui.store.SessionsOfUser(r.Context(), user.ID, now)
	if err != nil {
		ui.logger.Error("list sessions", "error", err)
	}
	for i := range data.Keys {
		ui.showSessions(&data.Keys[i], sessions[data.Keys[i].ID], servers)
		if wait := data.Keys[i].CodeWaitUntil; wait != nil && !now.Before(*wait) {
			data.Keys[i].CodeWaitUntil = nil
		}
	}
	ui.pages.Render(w, status, "portal", page("mcp-auth-proxy", user, data))
}

func (ui *WebUI) handleRevokeKey(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	_ = r.ParseForm()
	id := r.PostForm.Get("id")
	key, err := ui.store.KeyByID(r.Context(), id)
	if err == nil && (key.UserID == nil || *key.UserID != user.ID) {
		err = store.ErrNotFound
	}
	if err == nil {
		err = ui.store.RevokeKey(r.Context(), id, time.Now().UTC())
	}
	ui.afterRemoval(w, r, "key", "/", err)
}

// handleEndKeySession ends one session of one of the user's keys, or all of them;
// the next tool call that it covered is gated again.
func (ui *WebUI) handleEndKeySession(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	_ = r.ParseForm()
	key, err := ui.store.KeyByID(r.Context(), r.PostForm.Get("id"))
	if err != nil || key.UserID == nil || *key.UserID != user.ID {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	what, err := ui.endSession(r.Context(), user, key, r.PostForm.Get(sessionField))
	if err != nil {
		ui.logger.Error("end key session", "key", key.ID, "error", err)
		http.Error(w, "could not end session", http.StatusInternalServerError)
		return
	}
	ui.logger.Info("key session ended", "key", key.ID, "user", user.Username, "server", what)
	toKey(w, r, key.ID)
}

// handleDeleteKey removes one of the user's revoked keys; its audit history
// stays.
func (ui *WebUI) handleDeleteKey(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	_ = r.ParseForm()
	id := r.PostForm.Get("id")
	err := ui.store.DeleteRevokedKey(r.Context(), id, user.ID)
	if errors.Is(err, store.ErrNotFound) {
		if key, _ := ui.store.KeyByID(r.Context(), id); key != nil && key.UserID != nil && *key.UserID == user.ID {
			http.Error(w, "not found", http.StatusNotFound) // the key is not revoked
			return
		}
	}
	if err == nil {
		ui.logger.Info("key removed", "key", id, "user", user.Username)
	}
	ui.afterRemoval(w, r, "key", "/", err)
}

// handleKeyUpstreams replaces the MCP servers of one of the user's keys.
func (ui *WebUI) handleKeyUpstreams(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "unreadable form", http.StatusBadRequest)
		return
	}
	key, err := ui.store.KeyByID(r.Context(), r.PostForm.Get("id"))
	if err != nil || key.UserID == nil || *key.UserID != user.ID || key.Revoked() {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	names, err := ui.validateChosenUpstreams(r.Context(), user, r.PostForm[upstreamField])
	if err != nil {
		ui.refuseForm(w, r, user, "upstreams", key.ID, fieldError{upstreamField, err.Error()}, r.PostForm)
		return
	}
	if err := ui.store.UpdateKeyUpstreams(r.Context(), key.ID, user.ID, names); err != nil {
		ui.logger.Error("update key upstreams", "key", key.ID, "error", err)
		http.Error(w, "could not update key", http.StatusInternalServerError)
		return
	}
	ui.logger.Info("key upstreams updated", "key", key.ID, "user", user.Username, "upstreams", names)
	toKey(w, r, key.ID)
}

// toKey goes back to the key's row on the portal, which takes the focus.
func toKey(w http.ResponseWriter, r *http.Request, id string) {
	http.Redirect(w, r, "/#key-"+url.PathEscape(id), http.StatusSeeOther)
}

func (ui *WebUI) handleAudit(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	q := store.AuditQuery{Since: ui.auditSince(time.Now()), Limit: auditPageSize + 1}
	if before := r.URL.Query().Get(beforeParam); before != "" {
		cursor, err := store.ParseAuditCursor(before)
		if err != nil {
			http.Error(w, "invalid page address", http.StatusBadRequest)
			return
		}
		q.Before = &cursor
	}
	entries, err := ui.store.ListAuditForUser(r.Context(), user.ID, q)
	if err != nil {
		ui.logger.Error("list audit", "error", err)
		http.Error(w, "could not load audit log", http.StatusInternalServerError)
		return
	}
	data := view.AuditData{Retention: retentionLabel(ui.cfg.Audit.Retention), Responses: responsesLabel(ui.cfg.Audit),
		Entries: entries, PageSize: auditPageSize, Paged: q.Before != nil}
	if len(entries) > auditPageSize {
		data.Entries = entries[:auditPageSize]
		data.Older = "/portal/audit?" + url.Values{beforeParam: {data.Entries[auditPageSize-1].Cursor().String()}}.Encode()
	}
	ui.pages.Render(w, http.StatusOK, "audit", page("audit log", user, data))
}

const (
	auditPageSize = 100
	beforeParam   = "before"
)

// auditSince is the retention cutoff that history and counts share. Older
// entries wait for the purge and are not shown.
func (ui *WebUI) auditSince(now time.Time) time.Time { return now.Add(-ui.cfg.Audit.Retention) }
