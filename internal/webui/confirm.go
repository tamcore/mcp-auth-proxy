package webui

import (
	"encoding/json"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// confirmPassword checks the current password of a signed-in user again. It has
// its own limit: a stolen session must not guess the password, and must not
// close the login of the owner. The status is 200 if the password is right.
func (ui *WebUI) confirmPassword(r *http.Request, user *store.User, password string) (int, string) {
	if _, ok := ui.confirms.attempt(user.ID, "", true); !ok {
		ui.logger.Warn("confirmation refused: too many failures", "user", user.Username, "remote", r.RemoteAddr)
		return http.StatusTooManyRequests, "Too many wrong passwords. Try again in a minute."
	}
	ok, checked := ui.checkPassword(r.Context(), user.PasswordHash, password)
	switch {
	case !checked:
		return http.StatusServiceUnavailable, "busy, try again"
	case !ok:
		ui.logger.Warn("wrong current password", "user", user.Username, "remote", r.RemoteAddr)
		return http.StatusBadRequest, "The current password is wrong."
	}
	ui.confirms.success(user.ID, "", true)
	return http.StatusOK, ""
}

// confirmUser accepts the current password in a form, or an answer to a
// confirmation challenge by a passkey of the user.
func (ui *WebUI) confirmUser(r *http.Request, pu *passkeyUser) (int, string) {
	if err := r.ParseForm(); err != nil {
		return http.StatusBadRequest, "unreadable form"
	}
	if pw := r.PostForm.Get("current"); pw != "" {
		return ui.confirmPassword(r, pu.user, pw)
	}
	data, ok := ui.ceremonies.finish(r, confirmCeremony, ui.ceremonyOwner(pu.user))
	if !ok {
		return http.StatusForbidden, "Enter your current password first."
	}
	cred, err := ui.webauthn.FinishLogin(pu, *data, r)
	if err != nil || cred.Authenticator.CloneWarning {
		ui.logger.Warn("passkey confirmation rejected", "user", pu.user.Username, "remote", r.RemoteAddr, "error", err)
		return http.StatusForbidden, "passkey not accepted"
	}
	if err := ui.markPasskeyUsed(r, cred); err != nil {
		ui.logger.Error("mark passkey used", "user", pu.user.Username, "error", err)
		return http.StatusInternalServerError, "could not record the confirmation"
	}
	return http.StatusOK, ""
}

// handlePasskeyConfirm starts a confirmation with a passkey of the user.
func (ui *WebUI) handlePasskeyConfirm(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok || ui.passkeysOff(w) {
		return
	}
	pu, err := ui.loadPasskeyUser(r, user)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{errorField: "could not load passkeys"})
		return
	}
	if len(pu.creds) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{errorField: "Enter your current password first."})
		return
	}
	assertion, data, err := ui.webauthn.BeginLogin(pu, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err == nil {
		err = ui.ceremonies.start(w, confirmCeremony, data, ui.ceremonyOwner(user))
	}
	if err != nil {
		ui.logger.Error("begin passkey confirmation", "user", user.Username, "error", err)
		writeJSON(w, http.StatusInternalServerError, map[string]string{errorField: startFailed})
		return
	}
	writeJSON(w, http.StatusOK, assertion)
}

// markPasskeyUsed stores the new sign count, or a cloned key goes undetected.
func (ui *WebUI) markPasskeyUsed(r *http.Request, cred *webauthn.Credential) error {
	raw, err := json.Marshal(cred)
	if err != nil {
		return err
	}
	return ui.store.MarkPasskeyUsed(r.Context(), cred.ID, string(raw), time.Now().UTC())
}
