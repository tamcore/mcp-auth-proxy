package server

import (
	"errors"
	"net/http"

	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/ui"
)

// confirmDecision answers an opened link or a link preview: it changes nothing,
// only the POST acts. A link that cannot decide anything gets the same answer
// as its POST.
func (s *Server) confirmDecision(w http.ResponseWriter, r *http.Request, approve bool, id, sig string) {
	req, err := s.gate.Request(r.Context(), id, sig)
	if err != nil {
		status, res := s.signResult(approve, err)
		res.Back = "/"
		s.pages.Render(w, status, "result", ui.Page{Title: res.Heading, Data: res})
		return
	}
	res := ui.ResultData{Tone: ui.ToneAsk, Heading: "Deny this request?", Confirm: "Deny",
		Message: "The tool call stays blocked, and the key gets no session.",
		Request: &ui.RequestDetails{Key: req.KeyLabel, KeyRef: req.KeyRef, Tool: req.Tool, Expires: req.Expires}}
	if approve {
		ttl := ui.FormatDuration(req.SessionTTL)
		res.Heading, res.Confirm = "Approve this request?", "Approve for "+ttl
		res.Message = "This authorizes the whole key for " + ttl + ", not only this tool call: until then, the " +
			"client can use every tool of the key without another code. It does not continue by itself: " +
			"tell it to try again."
	}
	s.pages.Render(w, http.StatusOK, "result", ui.Page{Title: "Confirm", Data: res})
}

func (s *Server) signResult(approve bool, err error) (int, ui.ResultData) {
	switch {
	case err == nil && approve:
		return http.StatusOK, ui.ResultData{Tone: ui.ToneOK, Heading: "Approved",
			Message: "The key is authorized. The AI client does not continue by itself: tell it to try again."}
	case err == nil:
		return http.StatusOK, ui.ResultData{Tone: ui.ToneDeny, Heading: "Denied",
			Message: "The tool call stays blocked, and the key gets no session."}
	case errors.Is(err, gate.ErrBadSignature):
		return http.StatusForbidden, ui.ResultData{Tone: ui.ToneError, Heading: "Forbidden",
			Message: "This link has an invalid signature."}
	case errors.Is(err, gate.ErrApproved):
		return http.StatusGone, ui.ResultData{Tone: ui.ToneOK, Heading: "Already approved",
			Message: "This request was approved before, and nothing was changed now. The portal shows whether " +
				"the key still has a session, and can end it."}
	case errors.Is(err, gate.ErrDenied):
		return http.StatusGone, ui.ResultData{Tone: ui.ToneDeny, Heading: "Already denied",
			Message: "This request was denied before, and nothing was changed now."}
	case errors.Is(err, gate.ErrSuperseded):
		return http.StatusGone, ui.ResultData{Tone: ui.ToneError, Heading: "No longer current",
			Message: "Nothing was changed. A newer request replaced this one, or the key was authorized, " +
				"ended or revoked in the meantime. The portal shows the current state."}
	case errors.Is(err, store.ErrNotFound), errors.Is(err, gate.ErrNotPending), errors.Is(err, gate.ErrExpired):
		return http.StatusNotFound, ui.ResultData{Tone: ui.ToneError, Heading: "Not found",
			Message: "This request is unknown or has expired."}
	default:
		s.logger.Error("decide request", "error", err)
		return http.StatusInternalServerError, ui.ResultData{Tone: ui.ToneError, Heading: "Try again",
			Message: "The proxy could not read or save the request. Nothing was changed. Open the link again."}
	}
}
