package webui

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

const (
	minKeyTTL = time.Minute
	maxKeyTTL = 7 * 24 * time.Hour
	ttlField  = "ttl"
)

var errKeyTTL = errors.New("enter a duration in whole seconds from 1m to 168h, for example 4h or 90m")

// parseKeyTTL turns the optional form value into ttl_seconds; 0 follows
// session_ttl. Fractions of a second are refused, because they are not stored.
func parseKeyTTL(s string) (int64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < minKeyTTL || d > maxKeyTTL || d%time.Second != 0 {
		return 0, errKeyTTL
	}
	return int64(d / time.Second), nil
}

// retentionLabel renders a retention in days if it is two or more full days.
func retentionLabel(d time.Duration) string {
	const day = 24 * time.Hour
	if d >= 2*day && d%day == 0 {
		return fmt.Sprintf("%d days", d/day)
	}
	return view.FormatDuration(d)
}

// handleKeyTTL sets or clears the session TTL of one of the user's keys.
func (ui *WebUI) handleKeyTTL(w http.ResponseWriter, r *http.Request) {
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
	ttl, err := parseKeyTTL(r.PostForm.Get(ttlField))
	if err != nil {
		ui.refuseForm(w, r, user, ttlField, key.ID, fieldError{ttlField, err.Error()}, r.PostForm)
		return
	}
	if err := ui.store.UpdateKeyTTL(r.Context(), key.ID, user.ID, ttl); err != nil {
		ui.logger.Error("update key ttl", "key", key.ID, "error", err)
		http.Error(w, "could not update key", http.StatusInternalServerError)
		return
	}
	ui.logger.Info("key session ttl updated", "key", key.ID, "user", user.Username, "ttl_seconds", ttl)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
