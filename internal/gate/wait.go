package gate

import (
	"fmt"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// A key waits after each round of wrong codes, twice as long each time. This
// counts over all its requests until it gets a session.
const (
	firstWait = time.Minute
	maxWait   = 24 * time.Hour
	// maxDoublings reaches maxWait and stays far below an overflow.
	maxDoublings = 11
)

// codeWait is the wait after that many wrong codes of a key.
func (g *Gate) codeWait(failures int) time.Duration {
	if failures%g.maxAttempts != 0 {
		return 0
	}
	return min(maxWait, firstWait<<min(failures/g.maxAttempts-1, maxDoublings))
}

// WaitMessage tells a client why it cannot get or use a code now.
func WaitMessage(w *store.WaitError) string {
	until := w.Until.UTC().Format(time.RFC3339)
	if w.WrongCodes {
		return fmt.Sprintf("Blocked: too many wrong one-time codes for this key. No code is accepted before %s, and no "+
			"notification goes out until then. The owner can authorize the key in the web portal at any time.", until)
	}
	return fmt.Sprintf("Blocked: the last authorization request of this key was denied or used up. "+
		"Retry the tool call after %s for a new one, and only if the owner wants it.", until)
}
