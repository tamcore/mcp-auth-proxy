package webui

import (
	"errors"
	"net/http"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

// Only the route chooses the scope. A signed notification has its own handler.
func (ui *WebUI) handleApproval(all bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		user, ok := ui.sessions.Require(w, r, ui.store)
		if !ok {
			return
		}
		id := r.PathValue("id")
		d, err := approvalDuration(r)
		var granted gate.Granted
		if err == nil {
			granted, err = ui.approvals.ApprovePending(r.Context(), id, user.ID, gate.Approval{Duration: d, AllServers: all})
		}
		status, res := DecisionResult(true, granted, err)
		switch {
		case err == nil:
			ui.logger.Info("request approved from portal", "request", id, "key", granted.KeyID, "user", user.Username,
				"server", granted.Server, "all_servers", all, "expires_at", granted.Expires, "one_off", d != 0)
		case status == http.StatusInternalServerError:
			ui.logger.Error("approve request", "request", id, "error", err)
		}
		res.Back = "/"
		ui.pages.Render(w, status, "result", view.Page{Title: res.Heading, Data: res})
	}
}

const durationField = "duration"

// Old forms omit duration. A malformed choice must never fall back to the default.
func approvalDuration(r *http.Request) (time.Duration, error) {
	if err := r.ParseForm(); err != nil || r.URL.Query().Has(durationField) ||
		(r.ContentLength != 0 && len(r.PostForm) == 0) {
		return 0, gate.ErrApprovalDuration
	}
	values := r.PostForm[durationField]
	if len(values) == 0 || len(values) == 1 && values[0] == "default" {
		return 0, nil
	}
	if len(values) != 1 {
		return 0, gate.ErrApprovalDuration
	}
	d, err := time.ParseDuration(values[0])
	if err != nil || d <= 0 || view.FormatDuration(d) != values[0] {
		return 0, gate.ErrApprovalDuration
	}
	return d, nil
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
	case errors.Is(err, gate.ErrApprovalDuration):
		return http.StatusBadRequest, view.ResultData{Tone: view.ToneError, Heading: "Invalid session duration",
			Message: "Nothing was approved. Return to the portal and choose an available duration."}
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
