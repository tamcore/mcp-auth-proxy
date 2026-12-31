package webui

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
)

const (
	schemeHTTPS         = "https"
	clientsPath         = "/admin/clients"
	clientIDField       = "client_id"
	redirectsField      = "redirect_uris"
	clientRevisionField = "revision"
	changedClient       = "This client changed or is managed in config. Review the current list and try again."
)

func (ui *WebUI) clientNames(ctx context.Context) []string {
	clients, err := ui.store.ListOAuthClients(ctx)
	if err != nil {
		ui.logger.Error("list OAuth clients", "error", err)
		return nil
	}
	names := make([]string, 0, len(clients))
	for _, c := range clients {
		names = append(names, cmp.Or(c.Name, c.ClientID))
	}
	return names
}

func (ui *WebUI) handleClients(w http.ResponseWriter, r *http.Request) {
	admin, ok := ui.requireAdmin(w, r)
	if !ok {
		return
	}
	var data view.ClientsData
	if id := r.URL.Query().Get("edit"); id != "" {
		c, err := ui.store.OAuthClientByID(r.Context(), id)
		if err != nil || c.PortalRevision == "" {
			data.Error = changedClient
			ui.renderClients(w, r, admin, http.StatusConflict, data)
			return
		}
		data.ClientID, data.Name, data.Revision = c.ClientID, c.Name, c.PortalRevision
		data.Redirects = strings.Join(c.RedirectURIs, "\n")
	}
	ui.renderClients(w, r, admin, http.StatusOK, data)
}

func (ui *WebUI) renderClients(w http.ResponseWriter, r *http.Request, admin *store.User,
	status int, data view.ClientsData) {
	clients, err := ui.store.ListOAuthClients(r.Context())
	if err != nil {
		http.Error(w, "could not load OAuth clients", http.StatusInternalServerError)
		return
	}
	data.Clients, data.Submission = clients, newSubmission()
	ui.pages.Render(w, status, "clients", page("OAuth clients", admin, data))
}

func (ui *WebUI) handleChangeClient(w http.ResponseWriter, r *http.Request) {
	admin, ok := ui.requireAdmin(w, r)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "unreadable form", http.StatusBadRequest)
		return
	}
	f, now := r.PostForm, time.Now().UTC()
	id, revision := f.Get(clientIDField), f.Get(clientRevisionField)
	if r.URL.Path == clientsPath+"/delete" {
		err := ui.store.DeletePortalClient(r.Context(), id, revision, now)
		ui.clientResult(w, r, admin, id, "deleted", err)
		return
	}
	data := view.ClientsData{ClientID: id, Name: strings.TrimSpace(f.Get(nameField)), Redirects: f.Get(redirectsField)}
	if r.URL.Path == clientsPath+"/edit" {
		if revision == "" {
			ui.clientResult(w, r, admin, id, "edited", store.ErrNotFound)
			return
		}
		data.Revision = revision
	}
	c, invalid := parseClient(data)
	if invalid != nil {
		data.Form = view.FormState{Field: invalid.field, Message: invalid.message}
		ui.renderClients(w, r, admin, http.StatusBadRequest, data)
		return
	}
	if data.Revision != "" {
		ui.clientResult(w, r, admin, id, "edited", ui.store.EditPortalClient(r.Context(), c))
		return
	}
	c.CreatedAt = now
	submission := submissionHash(admin.ID, submissionOf(r))
	ui.clientResult(w, r, admin, id, "created", ui.store.CreatePortalClient(r.Context(), c, submission))
}

func (ui *WebUI) clientResult(w http.ResponseWriter, r *http.Request, admin *store.User, id, action string, err error) {
	switch {
	case errors.Is(err, store.ErrClientExists):
		ui.renderClients(w, r, admin, http.StatusConflict, view.ClientsData{
			Error: "That client ID or form is already in use. Check the list before registering again."})
	case errors.Is(err, store.ErrNotFound):
		ui.renderClients(w, r, admin, http.StatusConflict, view.ClientsData{Error: changedClient})
	case err != nil:
		ui.logger.Error("change OAuth client", "error", err)
		http.Error(w, "could not change OAuth client", http.StatusInternalServerError)
	default:
		ui.auditClientChange(r.Context(), admin, id, "OAuth client "+action)
		http.Redirect(w, r, clientsPath, http.StatusSeeOther)
	}
}

func (ui *WebUI) auditClientChange(ctx context.Context, admin *store.User, id, action string) {
	ui.logger.Info(action, "user", admin.Username, clientIDField, id)
	if !ui.cfg.Audit.Enabled {
		return
	}
	// The change has committed. Finish recording it even if the browser disconnects.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	args, err := json.Marshal(map[string]string{clientIDField: id})
	if err == nil {
		err = ui.store.AppendAudit(ctx, &store.AuditEntry{
			ID: "a_" + rand.Text(), UserID: admin.ID, KeyLabel: admin.Username, ToolName: action,
			Arguments: string(args), Outcome: store.AuditSuccess, CreatedAt: time.Now().UTC(),
		})
	}
	if err != nil {
		ui.logger.Error("audit OAuth client change", "error", err)
	}
}

func parseClient(data view.ClientsData) (*store.OAuthClient, *fieldError) {
	if !validClientID(data.ClientID) {
		return nil, &fieldError{clientIDField, "Use 1 to 128 letters (A–Z, a–z), digits, dots, underscores or hyphens."}
	}
	if data.Name == "" || !utf8.ValidString(data.Name) || utf8.RuneCountInString(data.Name) > 100 ||
		strings.IndexFunc(data.Name, func(r rune) bool { return !unicode.IsPrint(r) }) >= 0 {
		return nil, &fieldError{nameField, "Use 1 to 100 printable characters for the name."}
	}
	c := &store.OAuthClient{ClientID: data.ClientID, Name: data.Name, PortalRevision: data.Revision}
	for line := range strings.SplitSeq(data.Redirects, "\n") {
		address := strings.TrimSpace(line)
		if address == "" {
			continue
		}
		if !validClientRedirect(address) {
			return nil, &fieldError{redirectsField, "Use HTTPS or loopback HTTP without credentials or fragments."}
		}
		c.RedirectURIs = append(c.RedirectURIs, address)
	}
	if len(c.RedirectURIs) == 0 || len(c.RedirectURIs) > 16 {
		return nil, &fieldError{redirectsField, "Enter 1 to 16 redirect URIs, one per line."}
	}
	return c, nil
}

func validClientID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for _, r := range id {
		letter := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z'
		digit := r >= '0' && r <= '9'
		if !letter && !digit && !strings.ContainsRune("._-", r) {
			return false
		}
	}
	return true
}

func validClientRedirect(address string) bool {
	if len(address) > 2048 || !utf8.ValidString(address) ||
		strings.ContainsAny(address, "#\\*") || strings.IndexFunc(address, unicode.IsSpace) >= 0 {
		return false
	}
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" || u.User != nil || strings.HasSuffix(u.Host, ":") {
		return false
	}
	// The OAuth response adds parameters with URL.Query, which silently drops invalid pairs.
	if _, err := url.ParseQuery(u.RawQuery); err != nil || !validClientPort(u.Port()) {
		return false
	}
	if u.Scheme == schemeHTTPS {
		return true
	}
	return u.Scheme == "http" && loopbackClientHost(u)
}

func loopbackClientHost(u *url.URL) bool {
	if u.Host == "localhost" || u.Host == "localhost:"+u.Port() {
		return true
	}
	ip, err := netip.ParseAddr(u.Hostname())
	return err == nil && ip.IsLoopback() && ip.Zone() == ""
}

func validClientPort(port string) bool {
	if port == "" {
		return true
	}
	n, err := strconv.ParseUint(port, 10, 16)
	return err == nil && n > 0
}
