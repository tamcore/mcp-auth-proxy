package webui

import (
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"unicode"

	"github.com/tamcore/mcp-auth-proxy/internal/clientip"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	maxKeyNetworks = 32
	networksForm   = "networks"
	allowedField   = "allowed"
	trustedField   = "trusted"
	// networksRevField carries the networks that the form is based on.
	networksRevField = "networks_rev"
	networksChanged  = "The networks of this key changed after this page was opened, so nothing was saved."
)

// parseNetworks reads a comma- or space-separated list of CIDRs or addresses.
func parseNetworks(s string) ([]netip.Prefix, error) {
	entries := strings.FieldsFunc(s, func(r rune) bool { return r == ',' || unicode.IsSpace(r) })
	if len(entries) > maxKeyNetworks {
		return nil, fmt.Errorf("at most %d networks per list", maxKeyNetworks)
	}
	return clientip.ParsePrefixes(entries)
}

func formatNetworks(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, ", ")
}

// networksRev identifies the networks of a key.
func networksRev(allowed, trusted []netip.Prefix) string {
	return submissionHash(formatNetworks(allowed), formatNetworks(trusted))
}

// handleKeyNetworks sets the allowed and trusted networks of one of the user's
// keys, unless they changed after the form was shown.
func (ui *WebUI) handleKeyNetworks(w http.ResponseWriter, r *http.Request) {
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
	allowed, err := parseNetworks(r.PostForm.Get(allowedField))
	if err != nil {
		ui.refuseForm(w, r, user, networksForm, key.ID, fieldError{allowedField, err.Error()}, r.PostForm)
		return
	}
	trusted, err := parseNetworks(r.PostForm.Get(trustedField))
	if err != nil {
		ui.refuseForm(w, r, user, networksForm, key.ID, fieldError{trustedField, err.Error()}, r.PostForm)
		return
	}
	current := networksRev(key.AllowedCIDRs, key.TrustedCIDRs)
	if networksRev(allowed, trusted) == current { // also a form that was sent twice
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	err = store.ErrChanged
	if r.PostForm.Get(networksRevField) == current {
		err = ui.store.UpdateKeyNetworks(r.Context(), key, user.ID, allowed, trusted)
	}
	if errors.Is(err, store.ErrChanged) {
		ui.refuseForm(w, r, user, networksForm, key.ID, fieldError{networksRevField, networksChanged}, r.PostForm)
		return
	}
	if err != nil {
		ui.logger.Error("update key networks", "key", key.ID, "error", err)
		http.Error(w, "could not update key", http.StatusInternalServerError)
		return
	}
	ui.logger.Info("key networks updated", "key", key.ID, "user", user.Username,
		"allowed", formatNetworks(allowed), "trusted", formatNetworks(trusted))
	toKey(w, r, key.ID)
}
