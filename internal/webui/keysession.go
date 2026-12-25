package webui

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	fieldFor     = "for"
	fieldUntil   = "until"
	fieldUntilAt = "until_at"
)

var (
	errOneOffBoth  = errors.New("give a duration or an end time, not both")
	errOneOffEmpty = errors.New("give a duration or an end time")
	errOneOffUntil = errors.New("end time must be between 1m and 168h from now")
)

// parseOneOffSession reads the optional one-off end of a portal
// authorization: "for" is a duration, "until_at" the RFC 3339 instant app.js
// derives from "until" (datetime-local), which without JavaScript is read as
// UTC. A zero result follows the key's TTL; "one_off" demands an end.
func parseOneOffSession(f url.Values, now time.Time) (time.Time, error) {
	dur := strings.TrimSpace(f.Get(fieldFor))
	until := strings.TrimSpace(f.Get(fieldUntil))
	switch {
	case dur != "" && until != "":
		return time.Time{}, errOneOffBoth
	case dur != "":
		secs, err := parseKeyTTL(dur)
		if err != nil {
			return time.Time{}, err
		}
		return now.Add(time.Duration(secs) * time.Second), nil
	case until == "" && f.Get("one_off") != "":
		return time.Time{}, errOneOffEmpty
	case until == "":
		return time.Time{}, nil
	}
	end, err := parseUntil(strings.TrimSpace(f.Get(fieldUntilAt)), until)
	if err != nil {
		return time.Time{}, errOneOffUntil
	}
	if d := end.Sub(now); d < minKeyTTL || d > maxKeyTTL {
		return time.Time{}, errOneOffUntil
	}
	return end.UTC(), nil
}

func parseUntil(at, local string) (time.Time, error) {
	if at != "" {
		return time.Parse(time.RFC3339, at)
	}
	end, err := time.Parse("2006-01-02T15:04", local)
	if err != nil {
		end, err = time.Parse("2006-01-02T15:04:05", local)
	}
	return end, err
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
	until, err := parseOneOffSession(r.PostForm, time.Now())
	if err != nil {
		field := fieldFor
		if errors.Is(err, errOneOffUntil) {
			field = fieldUntil
		}
		ui.refuseForm(w, r, user, "one_off", key.ID, fieldError{field, err.Error()}, r.PostForm)
		return
	}
	servers, err := ui.userServers(r.Context(), user)
	if err != nil {
		ui.logger.Error("list user upstreams", "user", user.Username, "error", err)
		http.Error(w, "could not load your servers", http.StatusInternalServerError)
		return
	}
	scope, invalid := ui.chosenScope(r.PostForm.Get(sessionField), key, servers)
	if invalid != nil {
		ui.refuseForm(w, r, user, "one_off", key.ID, *invalid, r.PostForm)
		return
	}
	granted, err := ui.approvals.Authorize(r.Context(), key, scope, until, r.PostForm.Get("instead") != "")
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
		"server", scopeName(scope), "expires_at", granted.Expires, "one_off", !until.IsZero())
	toKey(w, r, key.ID)
}
