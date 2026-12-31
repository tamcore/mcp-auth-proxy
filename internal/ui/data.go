package ui

import (
	"slices"
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// LoginData feeds login.tmpl.
type LoginData struct {
	Next  string
	Error string
	// Expired explains that a submitted form was dropped with the session.
	Expired bool
	// Passkeys is false when the server's base_url cannot have any.
	Passkeys bool
}

// InviteData feeds invite.tmpl.
type InviteData struct {
	Token string
	Error string
}

// Server is an MCP server listed on the portal. ID is set only for the
// user's own servers, which can be deleted.
type Server struct {
	Name   string
	Kind   string
	Source string
	ID     string
	OAuth  bool
	Linked bool
	// CanEditURL is set only for an owned HTTP server. PlainURL is empty
	// when the saved address might include a credential.
	CanEditURL bool
	HasBearer  bool
	PlainURL   string
	// Replaces is the kind of the configured server of the same name that this
	// own one takes precedence over, empty for none.
	Replaces string
	// UsedBy lists the keys that have the server, empty for none.
	UsedBy string
	// Unusable marks an own server that the proxy does not start for this user.
	Unusable bool
}

// KeyServer is a server assigned to a key. Missing ones do not exist for the
// user any more and give the key no tools.
type KeyServer struct {
	Name    string
	Missing bool
}

// Key is an API key listed on the portal.
type Key struct {
	ID          string
	Ref         string
	Label       string
	Kind        string
	Upstreams   []KeyServer
	Revoked     bool
	LastUsed    *time.Time
	LastSuccess *time.Time
	// AuthorizedUntil is the end of the session for all servers, nil if none.
	AuthorizedUntil *time.Time
	// Sessions has every open session, the one for all servers first.
	Sessions []KeySession
	// Scopes has the servers for which the key can get a session now.
	Scopes []SessionScope
	// CodeWaitUntil is set while no code is accepted after too many wrong ones.
	CodeWaitUntil *time.Time
	// SessionTTL is the effective session lifetime; CustomTTL is empty when
	// the key follows session_ttl.
	SessionTTL string
	CustomTTL  string
	// AllowedNetworks and TrustedNetworks are comma-separated CIDRs, empty if none.
	AllowedNetworks string
	TrustedNetworks string
	// NetworksRev identifies both lists, so that an outdated form is refused.
	NetworksRev string
	// Whitelisted indicates a matching rule that does not require a read-only hint.
	Whitelisted bool
	// ReadOnlyWindow indicates a matching window that does require the hint.
	ReadOnlyWindow bool
}

// KeySession is an open session of a key. Name is empty if it is for all servers.
// Unused says that the key does not reach this exact server any more.
type KeySession struct {
	SessionScope
	Until  time.Time
	Unused bool
}

// OnlyScope returns the value of the server if the key has just one, so that it
// is chosen already.
func (k Key) OnlyScope() string {
	if len(k.Upstreams) != 1 || len(k.Scopes) != 1 {
		return ""
	}
	return k.Scopes[0].Value
}

// SessionScope is a server in a form about sessions. Value names exactly this
// server and account.
type SessionScope struct{ Name, Value string }

// Has reports whether the key has the named server.
func (k Key) Has(name string) bool {
	return slices.ContainsFunc(k.Upstreams, func(u KeyServer) bool { return u.Name == name })
}

// Missing returns the names of the key's servers that do not exist any more.
func (k Key) Missing() string {
	var names []string
	for _, u := range k.Upstreams {
		if u.Missing {
			names = append(names, u.Name)
		}
	}
	return strings.Join(names, ", ")
}

// PortalData feeds portal.tmpl. NewToken is set once, right after creation.
type PortalData struct {
	// View identifies the login that the page belongs to.
	View      string
	Error     string
	Form      FormState
	NoChannel bool // neither an ntfy target nor a device
	Pending   []Pending
	// ApprovalDurations are optional one-off choices shared by all pending cards.
	ApprovalDurations []string
	// PendingRev changes with the open requests and what is known about their
	// notifications.
	PendingRev string
	NewToken   string
	// Notice explains a create result that has no token.
	Notice string
	// Submission makes the create form single-use.
	Submission   string
	MCPEndpoint  string
	MCPURL       string
	Servers      []Server
	Keys         []Key
	DefaultTTL   string
	OAuthClients []string
}

// Pending is an open authorization request on one of the user's keys. Code
// is empty after a restart (the code then lives only in the notification).
type Pending struct {
	ID     string
	Key    string
	KeyRef string
	// KeyKind is static or oauth.
	KeyKind string
	Tool    string
	// CanAllow offers a permanent rule for the key and the tool.
	CanAllow bool
	// Server is what an approval authorizes; AllServers offers the whole key.
	Server     string
	AllServers bool
	// SessionTTL is the default length of an approval.
	SessionTTL string
	Expires    time.Time
	Code       string
	// Delivery says how the notification went, empty after a restart.
	Delivery string
	DenyURL  string
}

// PasskeyView is one passkey on the settings page; ID is base64url.
type PasskeyView struct {
	ID       string
	Name     string
	Created  time.Time
	LastUsed *time.Time
}

// SettingsData feeds settings.tmpl.
type SettingsData struct {
	Error          string
	Flash          string
	NotifyURL      string
	NotifyServer   string // NotifyURL without its path
	NotifyTopic    string
	NotifyHasToken bool
	// FormURL and FormTopic prefill the push target form: the saved target, or
	// the input that was refused.
	FormURL, FormTopic string
	// FormTokenMode is the selected access token option.
	FormTokenMode   string
	PasskeysEnabled bool
	Passkeys        []PasskeyView
	// PushKey is the VAPID public key; empty when Web Push is off.
	PushKey     string
	PushDevices []PushDevice
}

// PushDevice is one subscribed browser on the settings page.
type PushDevice struct {
	ID      string
	Label   string
	Created time.Time
}

// AuditFilters holds the submitted fields, independent of the page cursor.
type AuditFilters struct {
	Key, Server, Tool, Result, Search string
}

func (f AuditFilters) Active() bool { return f != (AuditFilters{}) }

type AuditKeyChoice struct{ Value, Label string }

// AuditData feeds audit.tmpl.
type AuditData struct {
	Filters        AuditFilters
	Keys           []AuditKeyChoice
	Servers, Tools []string
	Retention      string
	Responses      string
	Entries        []*store.AuditEntry
	PageSize       int
	// Paged marks a page after the first; Older is the address of the next one.
	Paged bool
	Older string
}

// AdminData feeds admin.tmpl. Invite is set once, right after minting.
type AdminData struct {
	Invite string
	// InviteFor is the user of Invite; InviteResets marks one who already has
	// a password.
	InviteFor    string
	InviteResets bool
	// Notice explains an invite result that has no link.
	Notice string
	// Submission makes the invite forms single-use.
	Submission string
	Users      []*store.User
	// Activity is keyed by user ID; a missing user has no activity.
	Activity map[string]store.ActivityStat
	Total    store.ActivityStat
	// Retention bounds the tool-call counts; empty when the audit log is off.
	Retention string
}

// ConsentPattern is a pattern with the tools that it matches now. Unknown says
// that the server did not answer. Without a Name, it stands for exactly the
// Matches, which then have Conditions.
type ConsentPattern struct {
	Name, Conditions string
	Matches          []string
	Unknown          bool
}

// ConsentData feeds consent.tmpl.
type ConsentData struct {
	Client        string
	ClientID      string
	RedirectURI   string
	CodeChallenge string
	State         string
	Account       string // empty if there are no user accounts
	Servers       []string
	SessionTTL    string
	// Allowed lists the tools that whitelist rules for all clients of the
	// account let the new key call without a code.
	Allowed []string
	// Patterns are those of the same rules that also cover future tools.
	Patterns []ConsentPattern
	// Conditional are those entries that also depend on the arguments.
	Conditional []ConsentPattern
	Scheduled   []ConsentWindow
	// Grantee binds the form to the account and servers on the page.
	Grantee string
	// Changed says that they differ from those on the submitted page.
	Changed bool
	Label   string
}

// Result tones.
const (
	ToneOK    = "ok"
	ToneDeny  = "deny"
	ToneError = "error"
	ToneAsk   = "ask"
)

// ResultData feeds result.tmpl.
type ResultData struct {
	Tone    string
	Heading string
	Message string
	// Back is an optional link target shown as "Back to portal".
	Back string
	// Link is an optional second target with its text.
	Link, LinkText string
	// Confirm, if set, labels a button that POSTs back to the current URL.
	Confirm string
	// Request, if set, says what the decision is about.
	Request *RequestDetails
	// Session, if set, says what was authorized.
	Session *SessionDetails
}

// SessionDetails is a session that just started. Server is empty for all servers.
type SessionDetails struct {
	Server string
	Until  time.Time
}

// RequestDetails is what a signed link may show of an authorization request.
type RequestDetails struct {
	Key, KeyRef, Tool, Server string
	Expires                   time.Time
}

// ClientsData feeds the admin OAuth registration page.
type ClientsData struct {
	Clients                   []*store.OAuthClient
	ClientID, Name, Redirects string
	Revision, Submission      string
	Error                     string
	Form                      FormState
}
