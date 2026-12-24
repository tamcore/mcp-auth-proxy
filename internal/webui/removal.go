package webui

import (
	"errors"
	"net/http"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// afterRemoval returns to the list after a removal with the result err. What is
// gone already counts as removed. The ID of another user gets the same answer,
// so that it does not reveal that it exists.
func (ui *WebUI) afterRemoval(w http.ResponseWriter, r *http.Request, what, list string, err error) {
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		ui.logger.Error("remove "+what, "error", err)
		http.Error(w, "could not remove the "+what, http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, list, http.StatusSeeOther)
}
