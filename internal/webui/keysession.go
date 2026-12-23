package webui

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const maxTZOffsetMinutes = 14 * 60

var (
	errOneOffBoth  = errors.New("give a duration or an end time, not both")
	errOneOffUntil = errors.New("end time must be between 1m and 168h from now")
	errOneOffTZ    = errors.New("invalid time zone offset")
)

// parseOneOffSession turns the optional "for" duration or "until" local time
// (datetime-local, tz minutes east of UTC) into a one-off session length; 0
// follows the key's TTL.
func parseOneOffSession(dur, until, tz string, now time.Time) (time.Duration, error) {
	dur, until = strings.TrimSpace(dur), strings.TrimSpace(until)
	switch {
	case dur != "" && until != "":
		return 0, errOneOffBoth
	case dur != "":
		secs, err := parseKeyTTL(dur)
		return time.Duration(secs) * time.Second, err
	case until == "":
		return 0, nil
	}
	zone, err := tzOffset(tz)
	if err != nil {
		return 0, err
	}
	end, err := time.ParseInLocation("2006-01-02T15:04", until, zone)
	if err != nil {
		end, err = time.ParseInLocation("2006-01-02T15:04:05", until, zone)
	}
	if err != nil {
		return 0, errOneOffUntil
	}
	d := end.Sub(now)
	if d < minKeyTTL || d > maxKeyTTL {
		return 0, errOneOffUntil
	}
	return d, nil
}

// tzOffset reads the browser's UTC offset in minutes; empty means UTC.
func tzOffset(s string) (*time.Location, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.UTC, nil
	}
	m, err := strconv.Atoi(s)
	if err != nil || m < -maxTZOffsetMinutes || m > maxTZOffsetMinutes {
		return nil, errOneOffTZ
	}
	return time.FixedZone("", m*60), nil
}

// handleAuthorizeKey grants one of the user's keys a session ahead of its
// next tool call, for the key's TTL or a one-off length.
func (ui *WebUI) handleAuthorizeKey(w http.ResponseWriter, r *http.Request) {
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
	ttl, err := parseOneOffSession(r.PostForm.Get("for"), r.PostForm.Get("until"), r.PostForm.Get("tz"), time.Now())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	expires, err := ui.approvals.Authorize(r.Context(), key, ttl)
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	if err != nil {
		ui.logger.Error("authorize key", "key", key.ID, "error", err)
		http.Error(w, "could not authorize key", http.StatusInternalServerError)
		return
	}
	ui.logger.Info("key authorized from portal", "key", key.ID, "user", user.Username,
		"expires_at", expires, "one_off", ttl > 0)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}
