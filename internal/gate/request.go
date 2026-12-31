package gate

import (
	"context"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// Request is what the holder of a signed link may see before the decision. It
// has no key ID, code or owner.
type Request struct {
	KeyLabel, KeyRef, Tool string
	Server                 string // what an approval covers
	Expires                time.Time
	SessionTTL             time.Duration // how long an approval lasts
}

// Request describes an open challenge to a holder of its signature. It changes
// nothing, so a link preview may call it.
func (g *Gate) Request(ctx context.Context, id, sig string) (*Request, error) {
	ch, err := g.openChallenge(ctx, id, sig)
	if err != nil {
		return nil, err
	}
	key, err := g.store.KeyByID(ctx, ch.KeyID)
	if err != nil {
		return nil, err
	}
	return &Request{KeyLabel: key.Label, KeyRef: key.Ref(), Tool: ch.ToolName, Server: ch.Server, Expires: ch.ExpiresAt,
		SessionTTL: g.sessionTTL(key)}, nil
}

// openChallenge returns the challenge if sig is valid and it still waits.
func (g *Gate) openChallenge(ctx context.Context, id, sig string) (*store.Challenge, error) {
	if !g.validSig(id, sig) {
		return nil, ErrBadSignature
	}
	ch, err := g.store.ChallengeByID(ctx, id)
	if err != nil {
		return nil, err
	}
	return g.pending(ch)
}

func (g *Gate) pending(ch *store.Challenge) (*store.Challenge, error) {
	switch {
	case ch.Status != store.ChallengePending:
		return nil, closedError(ch.Status)
	case !g.now().Before(ch.ExpiresAt):
		return nil, ErrExpired
	}
	return ch, nil
}

func (g *Gate) sessionTTL(key *store.Key) time.Duration {
	if key.TTLSeconds > 0 {
		return time.Duration(key.TTLSeconds) * time.Second
	}
	return g.defaultTTL
}
