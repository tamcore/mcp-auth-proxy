package webui

import (
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/egress"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	view "github.com/tamcore/mcp-auth-proxy/internal/ui"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// ntfyTimeout bounds validating a user's ntfy target.
const ntfyTimeout = 10 * time.Second

// WebUI is the login + portal handler set.
type WebUI struct {
	store      *store.Store
	cfg        *config.Config
	sessions   *Sessions
	pages      *view.Renderer
	approvals  Approvals
	links      *pendingLinks
	newTokens  *newTokens
	newInvites *newTokens
	webauthn   *webauthn.WebAuthn
	ceremonies *ceremonies
	logins     *loginLimiter
	confirms   *loginLimiter // by user ID
	// passwordChecks holds a token per running bcrypt comparison.
	passwordChecks chan struct{}
	logger         *slog.Logger
	// egress dials user-controlled destinations: own upstreams, ntfy.
	egress *http.Client
	ntfy   *http.Client

	// Devices sends Web Push; nil hides device subscriptions.
	Devices Devices

	// OnUpstreamsChanged runs after a user added, edited or deleted an own upstream, or
	// linked or unlinked an OAuth one.
	OnUpstreamsChanged func(userID string)
	// Processes tracks the stdio servers that a page starts, so that they end
	// with the proxy.
	Processes *upstream.Processes
}

// New builds the web UI.
func New(st *store.Store, cfg *config.Config, signSecret []byte, pages *view.Renderer,
	approvals Approvals, logger *slog.Logger) *WebUI {
	if logger == nil {
		logger = slog.Default()
	}
	wa, err := newWebAuthn(cfg.BaseURL)
	if err != nil {
		logger.Warn("passkeys disabled", "error", err)
	}
	secure := strings.HasPrefix(cfg.BaseURL, "https://")
	guard := egress.New(cfg.EgressAllow)
	sessions := NewSessions(signSecret, nil)
	sessions.secure = secure
	return &WebUI{
		webauthn:       wa,
		ceremonies:     &ceremonies{m: map[string]ceremony{}, secure: secure},
		logins:         newLoginLimiter(nil),
		confirms:       newLoginLimiter(nil),
		passwordChecks: make(chan struct{}, maxPasswordChecks),
		store:          st,
		cfg:            cfg,
		sessions:       sessions,
		pages:          pages,
		approvals:      approvals,
		links:          &pendingLinks{m: map[string]pendingLink{}},
		newTokens:      &newTokens{m: map[string]newToken{}},
		newInvites:     &newTokens{m: map[string]newToken{}},
		logger:         logger,
		egress:         guard.Client(0),
		ntfy: &http.Client{Transport: guard.Transport(), Timeout: ntfyTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}
}

// Register wires the web UI routes onto the mux.
func (ui *WebUI) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /login", ui.handleLoginPage)
	mux.HandleFunc("POST /login", ui.handleLogin)
	mux.HandleFunc("POST /logout", ui.handleLogout)
	mux.HandleFunc("GET /{$}", ui.handlePortal)
	mux.HandleFunc("POST /portal/key", ui.handleCreateKey)
	mux.HandleFunc("POST /portal/key/revoke", ui.handleRevokeKey)
	mux.HandleFunc("POST /portal/key/upstreams", ui.handleKeyUpstreams)
	mux.HandleFunc("POST /portal/key/ttl", ui.handleKeyTTL)
	mux.HandleFunc("POST /portal/key/networks", ui.handleKeyNetworks)
	mux.HandleFunc("POST /portal/key/delete", ui.handleDeleteKey)
	mux.HandleFunc("POST /portal/key/end-session", ui.handleEndKeySession)
	mux.HandleFunc("POST /portal/key/authorize", ui.handleAuthorizeKey)
	mux.HandleFunc("POST /portal/upstream", ui.handleAddUpstream)
	mux.Handle("GET /portal/upstream/url", http.RedirectHandler("/#servers", http.StatusSeeOther))
	mux.HandleFunc("POST /portal/upstream/url", ui.handleEditUpstreamURL)
	mux.HandleFunc("POST /portal/upstream/delete", ui.handleDeleteUpstream)
	mux.HandleFunc("POST /portal/pending/{id}/approve", ui.handleApproval(false))
	mux.HandleFunc("POST /portal/pending/{id}/approve-all", ui.handleApproval(true))
	mux.HandleFunc("GET "+whitelistPath, ui.handleWhitelist)
	mux.HandleFunc("POST "+whitelistPath, ui.handleSaveRule)
	mux.HandleFunc("POST "+whitelistPath+"/delete", ui.handleDeleteRule)
	mux.HandleFunc("POST "+schedulePath, ui.handleSaveSchedule)
	mux.HandleFunc("POST "+schedulePath+"/delete", ui.handleDeleteSchedule)
	mux.HandleFunc("POST /portal/pending/{id}/allow", ui.handleAllowPending)
	mux.HandleFunc("GET "+auditPath, ui.handleAudit)
	mux.HandleFunc("POST "+auditPath, ui.handleAudit)
	mux.HandleFunc("GET /invite/{token}", ui.handleInvitePage)
	mux.HandleFunc("POST /invite/{token}", ui.handleInviteSet)
	ui.registerAdmin(mux)
	mux.HandleFunc("POST /portal/upstream/link", ui.handleUpstreamLink)
	mux.HandleFunc("GET /portal/upstream/callback", ui.handleUpstreamCallback)
	mux.HandleFunc("POST /portal/upstream/unlink", ui.handleUpstreamUnlink)
	mux.HandleFunc("GET /portal/upstream/tools", ui.handleUpstreamTools)
	mux.HandleFunc("POST /portal/notify", ui.handleNotifySave)
	mux.HandleFunc("POST /portal/notify/delete", ui.handleNotifyDelete)
	mux.HandleFunc("POST /portal/push/subscribe", ui.handlePushSubscribe)
	mux.HandleFunc("POST /portal/push/delete", ui.handlePushDelete)
	mux.HandleFunc("GET /portal/pending", ui.handlePendingIDs)
	mux.HandleFunc("GET /settings", ui.handleSettings)
	mux.HandleFunc("POST /settings/password", ui.handlePasswordChange)
	mux.HandleFunc("POST /settings/passkeys/confirm", ui.handlePasskeyConfirm)
	mux.HandleFunc("POST /settings/passkeys/begin", ui.handlePasskeyBegin)
	mux.HandleFunc("POST /settings/passkeys/finish", ui.handlePasskeyFinish)
	mux.HandleFunc("POST /settings/passkeys/delete", ui.handlePasskeyDelete)
	mux.HandleFunc("POST /login/passkey/begin", ui.handleLoginPasskeyBegin)
	mux.HandleFunc("POST /login/passkey/finish", ui.handleLoginPasskeyFinish)
}

// Sessions exposes the session verifier for the OAuth authorize gate.
func (ui *WebUI) Sessions() *Sessions { return ui.sessions }

// Store exposes the store for the server package.
func (ui *WebUI) Store() *store.Store { return ui.store }

func (ui *WebUI) registerAdmin(mux *http.ServeMux) {
	mux.HandleFunc("GET /admin", ui.handleAdmin)
	mux.HandleFunc("GET "+clientsPath, ui.handleClients)
	mux.HandleFunc("POST "+clientsPath, ui.handleChangeClient)
	mux.HandleFunc("POST "+clientsPath+"/edit", ui.handleChangeClient)
	mux.HandleFunc("POST "+clientsPath+"/delete", ui.handleChangeClient)
	mux.HandleFunc("POST /admin/disable", ui.handleAdminDisable)
	mux.HandleFunc("POST /admin/invite", ui.handleAdminInvite)
}
