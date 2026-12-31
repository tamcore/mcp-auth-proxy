// Package gate is the one-time-code authorization state machine: it creates
// challenges, pushes them via a Notifier, verifies codes, grants sessions, and
// handles the HMAC-signed approve/deny URLs. The clock and randomness are
// injectable for tests.
package gate

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"slices"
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
	// ErrServerChanged: the server of the challenge, its linked account or the
	// servers of the key changed, so its approval would authorize something else.
	ErrServerChanged = errors.New("gate: the server of the challenge changed")

	ErrApprovalDuration = errors.New("gate: invalid approval duration")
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
	providerOf    ProviderFunc
	now           func() time.Time
	newID         func() string
	rand          io.Reader

	approvalDurations []time.Duration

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

	// ApprovalDurations lists the one-off choices allowed for pending requests.
	ApprovalDurations []time.Duration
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

		approvalDurations: slices.Clone(o.ApprovalDurations),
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

// ProviderFunc identifies the server and account that a key reaches by a name
// now; empty if there is none.
type ProviderFunc func(ctx context.Context, key *store.Key, server string) (string, error)

// SetProviders wires what tells the current servers of a key. An approval checks
// it: a challenge for a server that was replaced authorizes nothing.
func (g *Gate) SetProviders(f ProviderFunc) { g.providerOf = f }

// Check reports whether a live session of the key covers the server of a tool.
// all says that it is a session for all servers.
func (g *Gate) Check(ctx context.Context, keyID string, t store.ToolTarget) (all, ok bool) {
	sess, err := g.store.SessionFor(ctx, keyID, store.Scope{Server: t.Server, Provider: t.Provider}, g.now())
	return err == nil && sess.AllServers, err == nil
}

// Block gates a tool call: it creates (or reuses, respecting the re-notify
// floor) a challenge, pushes the notification, and returns the LLM-readable
// contract message. It returns ErrAuthorized if the key was authorized for the
// server of the tool after the caller checked; the call can then proceed.
func (g *Gate) Block(ctx context.Context, key *store.Key, t store.ToolTarget) (string, error) {
	toolName := t.FullName()
	ch, isNew, err := g.openRequest(ctx, key, t, g.now())
	if errors.Is(err, store.ErrSessionLive) {
		return "", ErrAuthorized
	}
	if wait, ok := errors.AsType[*store.WaitError](err); ok {
		return WaitMessage(wait), nil
	}
	if errors.Is(err, store.ErrOtherServer) {
		return otherServerMessage(key.Label, toolName, ch), nil
	}
	if err != nil {
		return "", err
	}
	if !isNew {
		d, known := g.Delivery(ch.ID)
		return blockedMessage(key.Label, t, g.digits, ch.ExpiresAt, known && len(d.Sent) == 0), nil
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
	return blockedMessage(key.Label, t, g.digits, ch.ExpiresAt, pushFailed), nil
}

// openRequest returns the key's open challenge if it is younger than the
// re-notify floor, or a new one.
func (g *Gate) openRequest(ctx context.Context, key *store.Key, t store.ToolTarget,
	now time.Time) (ch *store.Challenge, isNew bool, err error) {
	otp, err := g.genOTP()
	if err != nil {
		return nil, false, err
	}
	created := &store.Challenge{
		ID:         g.newID(),
		KeyID:      key.ID,
		OTPHash:    store.HashSecret(otp),
		ToolName:   t.FullName(),
		Server:     t.Server,
		Provider:   t.Provider,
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

func randomHex(r io.Reader, n int) string {
	b := make([]byte, n)
	if _, err := r.Read(b); err != nil {
		// crypto/rand failure is unrecoverable for id generation; panic-free fallback
		// still yields a unique-enough id via timestamp.
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}
