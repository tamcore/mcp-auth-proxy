package webui

import (
	"errors"
	"net/http"

	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

// handleApproveAll approves an open request with a session for all servers of
// its key. Signed links and codes authorize one server; this needs the owner's
// login.
func (ui *WebUI) handleApproveAll(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	id := r.PathValue("id")
	var granted gate.Granted
	_, key, err := ui.requestOf(r.Context(), user, id)
	if err == nil {
		granted, err = ui.approvals.ApproveAll(r.Context(), id)
	}
	status, res := DecisionResult(true, granted, err)
	switch {
	case err == nil:
		ui.logger.Info("request approved for all servers", "request", id, "key", key.ID, "user", user.Username,
			"expires_at", granted.Expires)
	case status == http.StatusInternalServerError:
		ui.logger.Error("approve for all servers", "request", id, "error", err)
	}
	res.Back = "/"
	ui.pages.Render(w, status, "result", view.Page{Title: res.Heading, Data: res})
}

// DecisionResult describes the result of a decision about a request.
func DecisionResult(approve bool, granted gate.Granted, err error) (int, view.ResultData) {
	switch {
	case err == nil && approve:
		return http.StatusOK, view.ResultData{Tone: view.ToneOK, Heading: "Approved",
			Session: &view.SessionDetails{Server: granted.Server, Until: granted.Expires},
			Message: "The AI client does not continue by itself: tell it to try again."}
	case err == nil:
		return http.StatusOK, view.ResultData{Tone: view.ToneDeny, Heading: "Denied",
			Message: "The tool call stays blocked, and no session starts."}
	case errors.Is(err, gate.ErrBadSignature):
		return http.StatusForbidden, view.ResultData{Tone: view.ToneError, Heading: "Forbidden",
			Message: "This link has an invalid signature."}
	case errors.Is(err, gate.ErrApproved):
		return http.StatusGone, view.ResultData{Tone: view.ToneOK, Heading: "Already approved",
			Message: "This request was approved before, and nothing was changed now. The portal shows whether " +
				"the key still has a session, and can end it."}
	case errors.Is(err, gate.ErrDenied):
		return http.StatusGone, view.ResultData{Tone: view.ToneDeny, Heading: "Already denied",
			Message: "This request was denied before, and nothing was changed now."}
	case errors.Is(err, gate.ErrServerChanged):
		return http.StatusConflict, view.ResultData{Tone: view.ToneError, Heading: "Server changed",
			Message: "Nothing was authorized. The server of this request, its linked account or the servers of the key " +
				"changed after the call. Tell the AI client to try again, then decide the new request."}
	case errors.Is(err, gate.ErrSuperseded):
		return http.StatusGone, view.ResultData{Tone: view.ToneError, Heading: "No longer current",
			Message: "Nothing was changed. A newer request replaced this one, or the key was authorized, " +
				"ended or revoked in the meantime. The portal shows the current state."}
	case errors.Is(err, store.ErrNotFound), errors.Is(err, gate.ErrNotPending), errors.Is(err, gate.ErrExpired):
		return http.StatusNotFound, view.ResultData{Tone: view.ToneError, Heading: "Not found",
			Message: "This request is unknown or has expired."}
	default:
		return http.StatusInternalServerError, view.ResultData{Tone: view.ToneError, Heading: "Try again",
			Message: "The proxy could not read or save the request. Nothing was changed. Open the link again."}
	}
}
