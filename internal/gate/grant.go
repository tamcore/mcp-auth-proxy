package gate

import (
	"cmp"
	"context"
	"crypto/hmac"
	"errors"
	"slices"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// Granted is a session that somebody just started. Server is empty if it covers
// all servers of the key.
type Granted struct {
	KeyID   string
	Server  string
	Expires time.Time
}

// Verify checks an OTP against the key's pending challenge and, on success,
// grants a session (origin otp) for the server of the challenge. After too many wrong
// codes it returns a store.WaitError for every code, also the right one.
func (g *Gate) Verify(ctx context.Context, key *store.Key, otp string) (Granted, error) {
	now := g.now()
	ch, err := g.store.PendingChallengeAny(ctx, key.ID)
	if errors.Is(err, store.ErrNotFound) {
		return Granted{}, g.waitOr(ctx, key, now, ErrNoChallenge)
	}
	if err != nil {
		return Granted{}, err
	}
	if !now.Before(ch.ExpiresAt) {
		_ = g.store.ResolveChallenge(ctx, ch.ID, store.ChallengeExhausted)
		return Granted{}, g.waitOr(ctx, key, now, ErrExpired)
	}
	if !hmac.Equal([]byte(store.HashSecret(otp)), []byte(ch.OTPHash)) {
		return Granted{}, g.recordWrongAttempt(ctx, ch, now)
	}
	if err := g.stillCurrent(ctx, ch); err != nil {
		return Granted{}, err
	}
	granted, err := g.grantSession(ctx, session{keyID: key.ID, scope: ch.Scope(), origin: store.OriginOTP, now: now},
		store.Grant{ChallengeID: ch.ID, MaxAttempts: g.maxAttempts})
	return granted, notPending(err, ErrExhausted)
}

// waitOr returns the wait after wrong codes if there is one, or else reason.
func (g *Gate) waitOr(ctx context.Context, key *store.Key, now time.Time, reason error) error {
	return cmp.Or(g.store.CodeWait(ctx, key.ID, now), reason)
}

func (g *Gate) recordWrongAttempt(ctx context.Context, ch *store.Challenge, now time.Time) error {
	attempts, err := g.store.ReserveAttempt(ctx, ch, g.maxAttempts, now, g.codeWait)
	if err != nil {
		return notPending(err, ErrExhausted)
	}
	if attempts < g.maxAttempts {
		return ErrWrongCode
	}
	if err := g.store.ResolveChallenge(ctx, ch.ID, store.ChallengeExhausted); err != nil {
		return notPending(err, ErrExhausted)
	}
	return ErrExhausted
}

// notPending maps the store's lost-race error to the gate error callers see.
func notPending(err, as error) error {
	if errors.Is(err, store.ErrNotPending) {
		return as
	}
	return err
}

// session is what grantSession starts; a zero expires follows the key's stored
// TTL, then the default.
type session struct {
	keyID, origin string
	scope         store.Scope
	now, expires  time.Time
}

// grantSession reads the TTL here because callers may hold a key loaded before
// its last edit.
func (g *Gate) grantSession(ctx context.Context, s session, how store.Grant) (Granted, error) {
	if s.expires.IsZero() {
		key, err := g.store.KeyByID(ctx, s.keyID)
		if err != nil {
			return Granted{}, err
		}
		s.expires = s.now.Add(g.sessionTTL(key))
	}
	if err := g.store.GrantSession(ctx, &store.Session{KeyID: s.keyID, Scope: s.scope, CreatedAt: s.now,
		ExpiresAt: s.expires, Origin: s.origin}, how); err != nil {
		return Granted{}, err
	}
	return Granted{KeyID: s.keyID, Server: s.scope.Server, Expires: s.expires}, nil
}

// stillCurrent closes the challenge and returns ErrServerChanged if its server is
// no longer the one that the key reaches by this name.
func (g *Gate) stillCurrent(ctx context.Context, ch *store.Challenge) error {
	if g.providerOf == nil {
		return nil
	}
	key, err := g.store.KeyByID(ctx, ch.KeyID)
	if err != nil {
		return err
	}
	now, err := g.providerOf(ctx, key, ch.Server)
	if err != nil { // it can still be the same one: the request stays open
		return err
	}
	if now != "" && now == ch.Provider && slices.Contains(key.Upstreams, ch.Server) {
		return nil
	}
	if err := g.store.ResolveChallenge(ctx, ch.ID, store.ChallengeSuperseded); err != nil {
		return g.undecided(ctx, ch.ID, err)
	}
	return ErrServerChanged
}

// Authorize grants key a session for scope without a challenge; the owner does
// this from the portal (origin approve). A non-zero until is a one-off end that
// overrides the key's TTL for this session only; the caller bounds it. instead
// ends a session for all servers, so that only the narrower one stays.
func (g *Gate) Authorize(ctx context.Context, key *store.Key, scope store.Scope, until time.Time,
	instead bool) (Granted, error) {
	return g.grantSession(ctx, session{keyID: key.ID, scope: scope, origin: store.OriginApprove, now: g.now(),
		expires: until}, store.Grant{Instead: instead})
}

// Approve handles the Approve button: sig must be the lowercase hex
// HMAC-SHA256 of the challenge id under the sign secret. On success the
// challenge is approved and a session for its server is granted (origin approve).
func (g *Gate) Approve(ctx context.Context, id, sig string) (Granted, error) {
	ch, err := g.decidable(ctx, id, sig)
	if err != nil {
		return Granted{}, err
	}
	return g.approve(ctx, ch, Approval{})
}

// Approval is an owner's decision on a pending challenge. The zero value
// uses the key's current TTL and covers only the server that triggered it.
type Approval struct {
	Duration   time.Duration
	AllServers bool
}

// ApprovePending accepts a choice from an authenticated owner. No server,
// provider or key can be supplied by the caller.
func (g *Gate) ApprovePending(ctx context.Context, id, ownerID string, choice Approval) (Granted, error) {
	ch, key, err := g.store.ChallengeForOwner(ctx, id, ownerID)
	if err != nil {
		return Granted{}, err
	}
	if key.Revoked() {
		return Granted{}, store.ErrNotFound
	}
	if _, err = g.pending(ch); err != nil {
		if errors.Is(err, ErrExpired) {
			_ = g.store.ResolveChallenge(ctx, id, store.ChallengeExhausted)
		}
		return Granted{}, err
	}
	if d := choice.Duration; d != 0 && (!config.ValidKeyTTL(d) || !slices.Contains(g.approvalDurations, d)) {
		return Granted{}, ErrApprovalDuration
	}
	return g.approve(ctx, ch, choice)
}

func (g *Gate) approve(ctx context.Context, ch *store.Challenge, choice Approval) (Granted, error) {
	if err := g.stillCurrent(ctx, ch); err != nil {
		return Granted{}, err
	}
	s := session{keyID: ch.KeyID, scope: ch.Scope(), origin: store.OriginApprove, now: g.now()}
	if !s.now.Before(ch.ExpiresAt) {
		_ = g.store.ResolveChallenge(ctx, ch.ID, store.ChallengeExhausted)
		return Granted{}, ErrExpired
	}
	if choice.AllServers {
		s.scope = store.AllServers()
	}
	if choice.Duration != 0 {
		s.expires = s.now.Add(choice.Duration)
	}
	granted, err := g.grantSession(ctx, s, store.Grant{ChallengeID: ch.ID})
	return granted, g.undecided(ctx, ch.ID, err)
}
