// Package gate is the one-time-code authorization state machine: it creates
// challenges, pushes them via a Notifier, verifies codes, grants sessions, and
// handles the HMAC-signed approve/deny URLs. The clock and randomness are
// injectable for tests.
package gate

import (
	"cmp"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// Sentinel errors.
var (
	ErrNoChallenge  = errors.New("gate: no pending challenge for this key")
	ErrWrongCode    = errors.New("gate: wrong one-time code")
	ErrExpired      = errors.New("gate: challenge expired")
	ErrExhausted    = errors.New("gate: challenge exhausted")
	ErrBadSignature = errors.New("gate: missing or invalid signature")
	ErrNotPending   = errors.New("gate: challenge is not pending")
	// ErrApproved, ErrDenied: somebody already decided the challenge.
	ErrApproved = errors.New("gate: challenge already approved")
	ErrDenied   = errors.New("gate: challenge already denied")
	// ErrSuperseded: a newer request or a change of the key's authorization
	// replaced the challenge before anyone decided it.
	ErrSuperseded = errors.New("gate: challenge superseded")
	// ErrAuthorized: Block found that the key got a session in the meantime.
	ErrAuthorized = errors.New("gate: key is already authorized")
)

// Gate is the OTP challenge/session state machine.
type Gate struct {
	store         *store.Store
	digits        int
	expiry        time.Duration
	maxAttempts   int
	renotifyFloor time.Duration
	defaultTTL    time.Duration
	baseURL       string
	secret        []byte
	notifier      Notifier
	now           func() time.Time
	newID         func() string
	rand          io.Reader

	// codes holds the plaintext code of open challenges for the portal; it is
	// never persisted, so a restart only loses the portal display.
	codesMu sync.Mutex
	codes   map[string]pendingCode

	// OnChallenge fires once per newly created challenge (metrics hook).
	OnChallenge func(ctx context.Context, key *store.Key)
}

// Options configures a Gate.
type Options struct {
	Store         *store.Store
	Digits        int
	Expiry        time.Duration
	MaxAttempts   int
	RenotifyFloor time.Duration
	DefaultTTL    time.Duration
	BaseURL       string
	SignSecret    []byte
	Notifier      Notifier
	Now           func() time.Time
	NewID         func() string
	Rand          io.Reader
}

// New builds a Gate. Zero Now/NewID/Rand get production defaults.
func New(o Options) *Gate {
	g := &Gate{
		store:         o.Store,
		digits:        o.Digits,
		expiry:        o.Expiry,
		maxAttempts:   o.MaxAttempts,
		renotifyFloor: o.RenotifyFloor,
		defaultTTL:    o.DefaultTTL,
		baseURL:       o.BaseURL,
		secret:        o.SignSecret,
		notifier:      o.Notifier,
		now:           o.Now,
		newID:         o.NewID,
		rand:          o.Rand,
		codes:         map[string]pendingCode{},
	}
	if g.now == nil {
		g.now = func() time.Time { return time.Now().UTC() }
	}
	if g.newID == nil {
		g.newID = func() string { return randomHex(g.randOrDefault(), 16) }
	}
	if g.rand == nil {
		g.rand = rand.Reader
	}
	return g
}

func (g *Gate) randOrDefault() io.Reader {
	if g.rand != nil {
		return g.rand
	}
	return rand.Reader
}

// SetNotifier wires the push notifier after construction, so the notifier can
// close over this gate's ApproveURL/DenyURL.
func (g *Gate) SetNotifier(n Notifier) { g.notifier = n }

// Check reports whether the key has a live session.
func (g *Gate) Check(ctx context.Context, keyID string) bool {
	_, err := g.store.GetSession(ctx, keyID, g.now())
	return err == nil
}

// Block gates a tool call: it creates (or reuses, respecting the re-notify
// floor) a challenge, pushes the notification, and returns the LLM-readable
// contract message. It returns ErrAuthorized if the key was authorized after
// the caller checked; the call can then proceed. provider is the exact server of
// the tool, empty if unknown; the challenge keeps it.
func (g *Gate) Block(ctx context.Context, key *store.Key, toolName, provider string) (string, error) {
	ch, isNew, err := g.openRequest(ctx, key, toolName, provider, g.now())
	if errors.Is(err, store.ErrSessionLive) {
		return "", ErrAuthorized
	}
	if wait, ok := errors.AsType[*store.WaitError](err); ok {
		return WaitMessage(wait), nil
	}
	if err != nil {
		return "", err
	}
	if !isNew {
		d, known := g.Delivery(ch.ID)
		return blockedMessage(key.Label, toolName, g.digits, ch.ExpiresAt, known && len(d.Sent) == 0), nil
	}
	if g.OnChallenge != nil {
		g.OnChallenge(ctx, key)
	}
	pushFailed := false
	if g.notifier != nil {
		d, err := g.notifier.Notify(ctx, ch, key.Label)
		pushFailed = err != nil
		g.setDelivery(ch.ID, d)
	}
	return blockedMessage(key.Label, toolName, g.digits, ch.ExpiresAt, pushFailed), nil
}

// openRequest returns the key's open challenge if it is younger than the
// re-notify floor, or a new one.
func (g *Gate) openRequest(ctx context.Context, key *store.Key,
	toolName, provider string, now time.Time) (ch *store.Challenge, isNew bool, err error) {
	otp, err := g.genOTP()
	if err != nil {
		return nil, false, err
	}
	created := &store.Challenge{
		ID:         g.newID(),
		KeyID:      key.ID,
		OTPHash:    store.HashSecret(otp),
		ToolName:   toolName,
		Provider:   provider,
		Status:     store.ChallengePending,
		Attempts:   0,
		CreatedAt:  now,
		ExpiresAt:  now.Add(g.expiry),
		PendingOTP: otp,
	}
	ch, err = g.store.OpenChallenge(ctx, created, g.renotifyFloor)
	if err != nil || ch != created {
		return ch, false, err
	}
	g.rememberCode(ch.ID, otp, ch.ExpiresAt, now)
	return ch, true, nil
}

// Verify checks an OTP against the key's pending challenge and, on success,
// grants a session (origin otp) and returns its expiry. After too many wrong
// codes it returns a store.WaitError for every code, also the right one.
func (g *Gate) Verify(ctx context.Context, key *store.Key, otp string) (time.Time, error) {
	now := g.now()
	ch, err := g.store.PendingChallengeAny(ctx, key.ID)
	if errors.Is(err, store.ErrNotFound) {
		return time.Time{}, g.waitOr(ctx, key, now, ErrNoChallenge)
	}
	if err != nil {
		return time.Time{}, err
	}
	if !now.Before(ch.ExpiresAt) {
		_ = g.store.ResolveChallenge(ctx, ch.ID, store.ChallengeExhausted)
		return time.Time{}, g.waitOr(ctx, key, now, ErrExpired)
	}
	if !hmac.Equal([]byte(store.HashSecret(otp)), []byte(ch.OTPHash)) {
		return time.Time{}, g.recordWrongAttempt(ctx, ch, now)
	}
	expires, err := g.grantSession(ctx, key.ID, store.OriginOTP, now, time.Time{}, func(sess *store.Session) error {
		return g.store.GrantSessionByCode(ctx, sess, ch.ID, g.maxAttempts)
	})
	return expires, notPending(err, ErrExhausted)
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

// grantSession stores a session for the key until expires; a zero expires
// follows the key's stored TTL, then the default. The TTL is read here because
// callers may hold a key loaded before its last edit.
func (g *Gate) grantSession(ctx context.Context, keyID, origin string, now, expires time.Time,
	grant func(*store.Session) error) (time.Time, error) {
	if expires.IsZero() {
		key, err := g.store.KeyByID(ctx, keyID)
		if err != nil {
			return time.Time{}, err
		}
		expires = now.Add(g.sessionTTL(key))
	}
	sess := &store.Session{KeyID: keyID, CreatedAt: now, ExpiresAt: expires, Origin: origin}
	if err := grant(sess); err != nil {
		return time.Time{}, err
	}
	return expires, nil
}

// approval grants a session and approves the challenge, if there is one.
func (g *Gate) approval(ctx context.Context, challengeID string) func(*store.Session) error {
	return func(sess *store.Session) error { return g.store.GrantSession(ctx, sess, challengeID) }
}

// Authorize grants key a session without a challenge; the owner does this
// from the portal (origin approve). A non-zero until is a one-off end that
// overrides the key's TTL for this session only; the caller bounds it.
func (g *Gate) Authorize(ctx context.Context, key *store.Key, until time.Time) (time.Time, error) {
	return g.grantSession(ctx, key.ID, store.OriginApprove, g.now(), until, g.approval(ctx, ""))
}

// Approve handles the Approve button: sig must be the lowercase hex
// HMAC-SHA256 of the challenge id under the sign secret. On success the
// challenge is approved and a session is granted (origin approve).
func (g *Gate) Approve(ctx context.Context, id, sig string) error {
	ch, err := g.decidable(ctx, id, sig)
	if err != nil {
		return err
	}
	_, err = g.grantSession(ctx, ch.KeyID, store.OriginApprove, g.now(), time.Time{}, g.approval(ctx, id))
	return g.undecided(ctx, id, err)
}

// Deny handles the Deny button with the same signature rule.
func (g *Gate) Deny(ctx context.Context, id, sig string) error {
	if _, err := g.decidable(ctx, id, sig); err != nil {
		return err
	}
	return g.undecided(ctx, id, g.store.ResolveChallenge(ctx, id, store.ChallengeDenied))
}

// decidable returns the challenge if sig is valid and it still waits for the
// owner's decision.
func (g *Gate) decidable(ctx context.Context, id, sig string) (*store.Challenge, error) {
	ch, err := g.openChallenge(ctx, id, sig)
	if errors.Is(err, ErrExpired) {
		_ = g.store.ResolveChallenge(ctx, id, store.ChallengeExhausted)
	}
	return ch, err
}

// undecided explains a decision that lost the race for the challenge.
func (g *Gate) undecided(ctx context.Context, id string, err error) error {
	if !errors.Is(err, store.ErrNotPending) {
		return err
	}
	ch, err := g.store.ChallengeByID(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNotPending
	}
	if err != nil {
		return err
	}
	return closedError(ch.Status)
}

// closedError explains why a challenge no longer waits for a decision.
func closedError(status string) error {
	switch status {
	case store.ChallengeApproved:
		return ErrApproved
	case store.ChallengeDenied:
		return ErrDenied
	case store.ChallengeSuperseded:
		return ErrSuperseded
	}
	return ErrNotPending
}

// ApproveURL / DenyURL build the signed button URLs carried in the ntfy push.
func (g *Gate) ApproveURL(id string) string {
	return fmt.Sprintf("%s/approve/%s?sig=%s", g.baseURL, id, g.sig(id))
}
func (g *Gate) DenyURL(id string) string {
	return fmt.Sprintf("%s/deny/%s?sig=%s", g.baseURL, id, g.sig(id))
}

func (g *Gate) sig(id string) string {
	mac := hmac.New(sha256.New, g.secret)
	mac.Write([]byte(id))
	return hex.EncodeToString(mac.Sum(nil))
}

func (g *Gate) validSig(id, sig string) bool {
	if sig == "" {
		return false
	}
	return hmac.Equal([]byte(g.sig(id)), []byte(sig))
}

func (g *Gate) genOTP() (string, error) {
	mod := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(g.digits)), nil)
	n, err := rand.Int(g.randOrDefault(), mod)
	if err != nil {
		return "", fmt.Errorf("gate: generate otp: %w", err)
	}
	return fmt.Sprintf("%0*d", g.digits, n.Int64()), nil
}

// blockedMessage is the LLM-readable contract for a blocked call. It always
// names the key label, the tool, the code length and the expiry; pushFailed
// marks the variant used when the notification may not have been delivered.
func blockedMessage(keyLabel, toolName string, digits int, expires time.Time, pushFailed bool) string {
	msg := fmt.Sprintf("Blocked: tool %q on key %q requires a one-time code. "+
		"Ask the owner for the %d-digit code from their phone notification or the web portal (expires %s). "+
		"Then call the `auth` tool with that code (argument `otp`) and retry this exact tool call.",
		toolName, keyLabel, digits, expires.Format(time.RFC3339))
	if pushFailed {
		msg += " No phone notification went out; the owner finds the code in the web portal."
	}
	return msg
}

// AuthorizedMessage is the auth tool's success contract.
func AuthorizedMessage(expires time.Time) string {
	return fmt.Sprintf("Session authorized until %s. Retry the tool call you were blocked on.",
		expires.Format(time.RFC3339))
}

func randomHex(r io.Reader, n int) string {
	b := make([]byte, n)
	if _, err := r.Read(b); err != nil {
		// crypto/rand failure is unrecoverable for id generation; panic-free fallback
		// still yields a unique-enough id via timestamp.
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
