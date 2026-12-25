package server

import (
	"net/http"

	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/webui"
)

// confirmDecision answers an opened link or a link preview: it changes nothing,
// only the POST acts. A link that cannot decide anything gets the same answer
// as its POST.
func (s *Server) confirmDecision(w http.ResponseWriter, r *http.Request, approve bool, id, sig string) {
	req, err := s.gate.Request(r.Context(), id, sig)
	if err != nil {
		status, res := s.signResult(approve, gate.Granted{}, err)
		res.Back = "/"
		s.pages.Render(w, status, "result", ui.Page{Title: res.Heading, Data: res})
		return
	}
	res := ui.ResultData{Tone: ui.ToneAsk, Heading: "Deny this request?", Confirm: "Deny",
		Message: "The tool call stays blocked, and no session starts.",
		Request: &ui.RequestDetails{Key: req.KeyLabel, KeyRef: req.KeyRef, Tool: req.Tool,
			Server: req.Server, Expires: req.Expires}}
	if approve {
		ttl := ui.FormatDuration(req.SessionTTL)
		res.Heading, res.Confirm = "Approve this request?", "Approve "+req.Server+" only · "+ttl
		res.Message = "This authorizes the key for the server " + req.Server + " for " + ttl + ", not only for this tool " +
			"call: until then, the client can use every tool of the key on this server without another code, also those " +
			"that write or delete. Other servers need their own approval; the portal can approve all servers at once. " +
			"The client does not continue by itself: tell it to try again."
	}
	s.pages.Render(w, http.StatusOK, "result", ui.Page{Title: "Confirm", Data: res})
}

func (s *Server) signResult(approve bool, granted gate.Granted, err error) (int, ui.ResultData) {
	status, res := webui.DecisionResult(approve, granted, err)
	if status == http.StatusInternalServerError {
		s.logger.Error("decide request", "error", err)
	}
	return status, res
}
