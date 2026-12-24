package gate

import (
	"context"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// Notifier pushes a challenge to the owner's phone.
type Notifier interface {
	// Notify reports which channels took the message. The error says why none
	// did, or is nil.
	Notify(ctx context.Context, ch *store.Challenge, keyLabel string) (Delivery, error)
}

// Delivery names the channels that took over a notification and those that did
// not, for example "ntfy" or "2 devices". Both are empty if none is set up.
// That a channel took a message does not mean that it reached the phone.
type Delivery struct {
	Sent, Failed []string
}

type pendingCode struct {
	otp      string
	expires  time.Time
	delivery *Delivery // nil until the notifier is done
}

func (g *Gate) setDelivery(id string, d Delivery) {
	g.codesMu.Lock()
	defer g.codesMu.Unlock()
	if c, ok := g.codes[id]; ok {
		c.delivery = &d
		g.codes[id] = c
	}
}

// Delivery returns how the notification of an open challenge went; false while
// it is on the way, and for a challenge from before a restart.
func (g *Gate) Delivery(id string) (Delivery, bool) {
	g.codesMu.Lock()
	defer g.codesMu.Unlock()
	c, ok := g.codes[id]
	if !ok || c.delivery == nil || !g.now().Before(c.expires) {
		return Delivery{}, false
	}
	return *c.delivery, true
}

func (g *Gate) rememberCode(id, otp string, expires, now time.Time) {
	g.codesMu.Lock()
	defer g.codesMu.Unlock()
	for k, c := range g.codes {
		if !now.Before(c.expires) {
			delete(g.codes, k)
		}
	}
	g.codes[id] = pendingCode{otp: otp, expires: expires}
}

// PendingCode returns the plaintext code of an open challenge, if this
// process created it and it has not expired.
func (g *Gate) PendingCode(id string) (string, bool) {
	g.codesMu.Lock()
	defer g.codesMu.Unlock()
	c, ok := g.codes[id]
	if !ok || !g.now().Before(c.expires) {
		return "", false
	}
	return c.otp, true
}
