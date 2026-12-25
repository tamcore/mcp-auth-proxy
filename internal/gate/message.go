package gate

import (
	"fmt"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// blockedMessage is the LLM-readable contract for a blocked call. It always
// names the key label, the tool, the code length, the expiry and the server that
// the code covers; pushFailed marks the variant used when the notification may
// not have been delivered.
func blockedMessage(keyLabel string, t store.ToolTarget, digits int, expires time.Time, pushFailed bool) string {
	msg := fmt.Sprintf("Blocked: tool %q on key %q requires a one-time code. "+
		"Ask the owner for the %d-digit code from their phone notification or the web portal (expires %s). "+
		"Then call the `auth` tool with that code (argument `otp`) and retry this exact tool call. "+
		"The code covers the server %q only; tools of other servers need their own.",
		t.FullName(), keyLabel, digits, expires.Format(time.RFC3339), t.Server)
	if pushFailed {
		msg += " No phone notification went out; the owner finds the code in the web portal."
	}
	return msg
}

// otherServerMessage is for a call while the owner still has to decide about
// another server: a key has one open request.
func otherServerMessage(keyLabel, toolName string, open *store.Challenge) string {
	return fmt.Sprintf("Blocked: tool %q on key %q requires a one-time code, but a request for the server "+
		"%q is still open, and its code does not cover this tool. Let the owner approve or deny that request first, or wait "+
		"until it expires (%s). Then retry this exact tool call to get a request of its own.",
		toolName, keyLabel, open.Server, open.ExpiresAt.Format(time.RFC3339))
}

// AuthorizedMessage is the auth tool's success contract.
func AuthorizedMessage(g Granted) string {
	return fmt.Sprintf("Session authorized until %s. It covers the server %q only. "+
		"Retry the tool call you were blocked on.",
		g.Expires.Format(time.RFC3339), g.Server)
}
