package webui

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

const (
	minKeyTTL = time.Minute
	maxKeyTTL = 7 * 24 * time.Hour
)

var errKeyTTL = errors.New("session TTL must be a duration in whole seconds between 1m and 168h, e.g. 4h or 90m")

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

// formatTTL renders a duration without zero parts (8h, 1h30m, 1h5s), in a form
// that time.ParseDuration reads back exactly.
func formatTTL(d time.Duration) string {
	var b strings.Builder
	for _, u := range []struct {
		size time.Duration
		name string
	}{{time.Hour, "h"}, {time.Minute, "m"}} {
		if n := d / u.size; n > 0 {
			fmt.Fprintf(&b, "%d%s", n, u.name)
		}
		d %= u.size
	}
	if d > 0 || b.Len() == 0 {
		b.WriteString(d.String()) // seconds, with their fraction if any
	}
	return b.String()
}

// retentionLabel renders a retention in days if it is two or more full days.
func retentionLabel(d time.Duration) string {
	const day = 24 * time.Hour
	if d >= 2*day && d%day == 0 {
		return fmt.Sprintf("%d days", d/day)
	}
	return formatTTL(d)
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
	ttl, err := parseKeyTTL(r.PostForm.Get("ttl"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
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
