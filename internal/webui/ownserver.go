package webui

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/scrub"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

const (
	serverForm          = "server"
	commandField        = "command"
	bearerField         = "bearer"
	preserveField       = "preserve_credentials"
	confirmField        = "current"
	authorizationHeader = "Authorization"
)

// fieldError is an input error that the user can correct at a field.
type fieldError struct{ field, message string }

// parseOwnServer reads the form for an own server.
func parseOwnServer(f url.Values, admin bool) (*store.UserUpstream, *fieldError) {
	name := strings.TrimSpace(f.Get(nameField))
	address := strings.TrimSpace(f.Get(urlField))
	command := strings.TrimSpace(f.Get(commandField))
	bearer := strings.TrimSpace(f.Get(bearerField))
	switch {
	case name == "":
		return nil, &fieldError{nameField, "Enter a name for the server."}
	case address == "" && command == "" && admin:
		return nil, &fieldError{urlField, "Enter a URL or a command."}
	case address == "" && command == "":
		return nil, &fieldError{urlField, "Enter the URL of the server."}
	case address != "" && command != "":
		return nil, &fieldError{commandField, "Enter a URL or a command, not both."}
	case bearer != "" && address == "":
		return nil, &fieldError{bearerField, "A bearer token works only with a URL. Remove it or enter a URL."}
	}
	up := &store.UserUpstream{Name: name, URL: address, CreatedAt: time.Now().UTC()}
	if command != "" {
		up.Command = strings.Fields(command)
	}
	if bearer != "" {
		up.Headers = map[string]string{authorizationHeader: "Bearer " + bearer}
	}
	return up, nil
}

func (ui *WebUI) handleAddUpstream(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "unreadable form", http.StatusBadRequest)
		return
	}
	if strings.TrimSpace(r.PostForm.Get(commandField)) != "" && !user.Admin {
		http.Error(w, "only admins may add stdio command servers", http.StatusForbidden)
		return
	}
	up, invalid := parseOwnServer(r.PostForm, user.Admin)
	if invalid == nil {
		invalid = ui.checkOwnServer(r, user, up)
	}
	if invalid != nil {
		ui.refuseServer(w, r, user, serverForm, "", *invalid)
		return
	}
	up.ID, up.UserID = newServerID(), user.ID
	if err := ui.store.CreateUserUpstream(r.Context(), up); err != nil {
		ui.logger.Error("save own upstream", "user", user.Username, "error", err)
		http.Error(w, "could not save the server", http.StatusInternalServerError)
		return
	}
	ui.upstreamsChanged(user.ID)
	http.Redirect(w, r, "/", http.StatusFound)
}

func newServerID() string {
	id := make([]byte, 8)
	_, _ = rand.Read(id)
	return "us_" + hex.EncodeToString(id)
}

func (ui *WebUI) handleEditUpstreamURL(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil || r.PostForm.Get(commandField) != "" {
		http.Error(w, "invalid URL edit", http.StatusBadRequest)
		return
	}
	id := r.PostForm.Get("id")
	name, oldURL, err := ui.store.UserUpstreamURL(r.Context(), user.ID, id)
	if err != nil {
		ui.editServerError(w, err)
		return
	}
	// The name belongs to the saved server. Resolve credentials before the
	// probe so it uses exactly the headers we would save.
	r.PostForm.Set(nameField, name)
	next, invalid := parseOwnServer(r.PostForm, false)
	if invalid == nil && next.URL == oldURL {
		invalid = &fieldError{urlField, "Enter a different URL."}
	}
	preserve := r.PostForm.Has(preserveField)
	if invalid == nil && preserve && !ui.preserveBearer(w, r, user, id, next) {
		return
	}
	if invalid == nil {
		invalid = ui.checkServerURL(r, user, next, preserve)
	}
	if invalid != nil {
		ui.refuseServer(w, r, user, "edit-url", id, *invalid)
		return
	}
	next.ID, next.UserID = newServerID(), user.ID
	if err := ui.store.ReplaceUserUpstreamURL(r.Context(), id, next); err != nil {
		ui.editServerError(w, err)
		return
	}
	ui.upstreamsChanged(user.ID)
	ui.logger.Info("own upstream URL changed", "user", user.Username, "upstream", name,
		"url", scrub.URL(next.URL), "preserved_credentials", preserve)
	http.Redirect(w, r, "/#servers", http.StatusSeeOther)
}

func isBearer(header string) bool {
	token, ok := strings.CutPrefix(header, "Bearer ")
	return ok && strings.TrimSpace(token) != ""
}

// A portal session alone must not be enough to send a saved token elsewhere.
// Confirm the owner's password before reading the header or probing the URL.
func (ui *WebUI) preserveBearer(w http.ResponseWriter, r *http.Request, user *store.User,
	id string, next *store.UserUpstream) bool {
	refuse := func(field, message string) bool {
		ui.refuseServer(w, r, user, "edit-url", id, fieldError{field, message})
		return false
	}
	if !slices.Equal(r.PostForm[preserveField], []string{"1"}) || next.Headers != nil {
		return refuse(bearerField, "Choose Preserve credentials or enter a new bearer token.")
	}
	password := r.PostForm.Get(confirmField)
	if password == "" {
		return refuse(confirmField, "Enter your current password to preserve credentials.")
	}
	status, msg := ui.confirmPassword(r, user, password)
	if status == http.StatusBadRequest {
		return refuse(confirmField, msg)
	}
	if status != http.StatusOK {
		http.Error(w, msg, status)
		return false
	}
	header, err := ui.store.UserUpstreamAuthorization(r.Context(), user.ID, id)
	if err != nil {
		ui.editServerError(w, err)
		return false
	}
	if !isBearer(header) {
		return refuse(bearerField, "This server has no saved bearer token.")
	}
	next.Headers = map[string]string{authorizationHeader: header}
	return true
}

func (ui *WebUI) editServerError(w http.ResponseWriter, err error) {
	if errors.Is(err, store.ErrNotFound) {
		http.Error(w, "server not found or already changed", http.StatusNotFound)
		return
	}
	ui.logger.Error("edit own upstream", "error", err)
	http.Error(w, "could not edit the server", http.StatusInternalServerError)
}

func (ui *WebUI) refuseServer(w http.ResponseWriter, r *http.Request, user *store.User,
	form, id string, invalid fieldError) {
	values, omitted := repeatableServer(r.PostForm)
	if len(omitted) > 0 {
		invalid.message += " Enter again what can have a secret: " + strings.Join(omitted, ", ") + "."
	}
	ui.refuseForm(w, r, user, form, id, invalid, values)
}

// repeatableServer returns the input that a refused form may show again, and
// the names of the fields that it leaves out because they can have a secret.
func repeatableServer(f url.Values) (values url.Values, omitted []string) {
	values = url.Values{nameField: f[nameField]}
	if address := strings.TrimSpace(f.Get(urlField)); isPlainURL(address) {
		values.Set(urlField, address)
	} else if address != "" {
		omitted = append(omitted, "the URL")
	}
	if command := strings.Fields(f.Get(commandField)); len(command) == 1 {
		values.Set(commandField, command[0])
	} else if len(command) > 1 {
		omitted = append(omitted, "the command")
	}
	if f.Get(bearerField) != "" {
		omitted = append(omitted, "the bearer token")
	}
	return values, omitted
}

// isPlainURL reports whether an address has nothing but a host and a usual MCP
// path. Some servers put the token in the path, and it can look like a word.
func isPlainURL(address string) bool {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return false
	}
	switch strings.TrimSuffix(u.EscapedPath(), "/") {
	case "", "/mcp", "/sse", "/api/mcp", "/v1/mcp":
		return true
	}
	return false
}

// checkOwnServer refuses a name that the user already has and an address that
// is not an MCP server.
func (ui *WebUI) checkOwnServer(r *http.Request, user *store.User, up *store.UserUpstream) *fieldError {
	isTaken := func(o *store.UserUpstream) bool { return o.Name == up.Name }
	if slices.ContainsFunc(ui.ownUpstreams(r, user.ID), isTaken) {
		return &fieldError{nameField, "You already have a server with this name."}
	}
	if up.URL == "" {
		return nil
	}
	return ui.checkServerURL(r, user, up, false)
}

func (ui *WebUI) checkServerURL(r *http.Request, user *store.User, up *store.UserUpstream, preserved bool) *fieldError {
	u, err := url.Parse(up.URL)
	if err != nil || u.Hostname() == "" || (u.Scheme != schemeHTTPS && u.Scheme != "http") {
		return &fieldError{urlField, "Enter the URL of the server, starting with https:// or http://."}
	}
	if err := ui.probeMCP(r.Context(), up); err != nil {
		ui.logger.Warn("own upstream check failed", "user", user.Username, "upstream", up.Name,
			"url", scrub.URL(up.URL), "preserved_credentials", preserved, "error", scrub.Error(err))
		if errors.Is(err, scrub.StatusError(http.StatusUnauthorized)) {
			return &fieldError{bearerField, "The server requires authentication (HTTP 401). Check the bearer token."}
		}
		return &fieldError{urlField, "This address did not answer as an MCP server."}
	}
	return nil
}

func (ui *WebUI) handleDeleteUpstream(w http.ResponseWriter, r *http.Request) {
	user, ok := ui.sessions.Require(w, r, ui.store)
	if !ok {
		return
	}
	_ = r.ParseForm()
	err := ui.store.DeleteUserUpstream(r.Context(), user.ID, r.PostForm.Get("id"))
	if err == nil {
		ui.upstreamsChanged(user.ID)
	}
	ui.afterRemoval(w, r, "server", "/", err)
}
