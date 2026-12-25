// Package webpush sends the one-time-code challenge to a user's browsers and
// devices via Web Push (RFC 8030), encrypted per RFC 8291 and signed with the
// proxy's VAPID key (RFC 8292).
package webpush

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"

	wp "github.com/SherClockHolmes/webpush-go"

	"github.com/tamcore/mcp-auth-proxy/internal/egress"
	"github.com/tamcore/mcp-auth-proxy/internal/scrub"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// KeysFile holds the VAPID key pair under the state directory.
const KeysFile = "vapid.json"

// ttl is how long the push service keeps an undelivered message; a code
// expires after 3 minutes anyway.
const ttl = 180

// Keys is the VAPID key pair, base64url as the browser Push API expects.
type Keys struct {
	Public  string `json:"public"`
	Private string `json:"private"`
}

// Payload is the JSON the service worker receives.
type Payload struct {
	Title   string `json:"title"`
	Body    string `json:"body"`
	Approve string `json:"approve,omitempty"`
	Deny    string `json:"deny,omitempty"`
	Server  string `json:"server,omitempty"` // what an approval covers
}

// EnsureKeys loads {stateDir}/vapid.json, creating it with mode 0600 if absent.
func EnsureKeys(stateDir string) (Keys, error) {
	path := filepath.Join(stateDir, KeysFile)
	var k Keys
	b, err := store.ReadOwnerOnly(path)
	if err == nil {
		if json.Unmarshal(b, &k) != nil || k.Public == "" || k.Private == "" {
			return Keys{}, fmt.Errorf("webpush: %s is not a valid key file", path)
		}
		return k, nil
	}
	if !os.IsNotExist(err) {
		return Keys{}, fmt.Errorf("webpush: read %s: %w", path, err)
	}
	if k.Private, k.Public, err = wp.GenerateVAPIDKeys(); err != nil {
		return Keys{}, fmt.Errorf("webpush: generate keys: %w", err)
	}
	b, _ = json.Marshal(k)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return Keys{}, fmt.Errorf("webpush: create %s: %w", path, err)
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return Keys{}, fmt.Errorf("webpush: write %s: %w", path, err)
	}
	return k, f.Close()
}

// Sender pushes to the subscriptions stored for a user.
type Sender struct {
	store      *store.Store
	client     *http.Client
	keys       Keys
	subscriber string
	logger     *slog.Logger
	cleanups   sync.WaitGroup
}

// New builds a sender. subscriber identifies the proxy to push services
// (its https base URL).
func New(st *store.Store, client *http.Client, keys Keys, subscriber string, logger *slog.Logger) *Sender {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	if logger == nil {
		logger = slog.Default()
	}
	return &Sender{store: st, client: egress.WithoutRedirects(client), keys: keys, subscriber: subscriber, logger: logger}
}

// PublicKey is the applicationServerKey for PushManager.subscribe.
func (s *Sender) PublicKey() string { return s.keys.Public }

// errGone means the push service dropped the subscription (404/410).
var errGone = errors.New("webpush: subscription gone")

// Send delivers one payload to one subscription.
func (s *Sender) Send(ctx context.Context, sub *store.PushSubscription, p Payload) error {
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	resp, err := wp.SendNotificationWithContext(ctx, body, &wp.Subscription{
		Endpoint: sub.Endpoint, Keys: wp.Keys{P256dh: sub.P256dh, Auth: sub.Auth},
	}, &wp.Options{
		HTTPClient: s.client, Subscriber: s.subscriber, TTL: ttl, Urgency: wp.UrgencyHigh,
		VAPIDPublicKey: s.keys.Public, VAPIDPrivateKey: s.keys.Private,
	})
	if err != nil {
		if ue, ok := errors.AsType[*url.Error](err); ok {
			err = ue.Err // the endpoint URL is a credential of the device
		}
		return fmt.Errorf("webpush: send: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	switch {
	case resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone:
		return errGone
	case resp.StatusCode/100 != 2:
		return fmt.Errorf("webpush: push service: %w", scrub.StatusError(resp.StatusCode))
	}
	return nil
}

// maxParallelSends bounds how many devices of a user are contacted at once.
const maxParallelSends = 8

// deliver runs send for each index, at most maxParallelSends at once, and
// returns the results in order.
func deliver(count int, send func(i int) error) []error {
	results := make([]error, count)
	slots := make(chan struct{}, maxParallelSends)
	var wg sync.WaitGroup
	for i := range count {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			results[i] = send(i)
		})
	}
	wg.Wait()
	return results
}

// Report counts the devices that took a message and those that did not,
// including the ones that the push service reports gone.
type Report struct{ Sent, Failed int }

// Push sends to the user's subscriptions in parallel, so a slow push service
// does not hold up the other devices, and returns how that went. ctx
// bounds all of it. Subscriptions the push service reports gone are deleted in
// the background, because the blocked tool call waits for Push.
func (s *Sender) Push(ctx context.Context, userID string, p Payload) (Report, error) {
	subs, err := s.store.ListPushSubscriptions(ctx, userID)
	if err != nil {
		return Report{}, err
	}
	results := deliver(len(subs), func(i int) error { return s.Send(ctx, subs[i], p) })
	sent := 0
	var errs []error
	var gone []*store.PushSubscription
	for i, sub := range subs {
		switch err := results[i]; {
		case err == nil:
			sent++
			s.logger.Info("push sent", "user_id", userID, "subscription", sub.ID, "label", sub.Label)
		case errors.Is(err, errGone):
			s.logger.Info("push subscription gone; removing it", "user_id", userID, "subscription", sub.ID)
			gone = append(gone, sub)
		default:
			errs = append(errs, fmt.Errorf("subscription %s: %w", sub.ID, err))
		}
	}
	if len(gone) > 0 {
		s.cleanups.Go(func() { s.forget(context.WithoutCancel(ctx), userID, gone) })
	}
	return Report{Sent: sent, Failed: len(subs) - sent}, errors.Join(errs...)
}

// forgetTimeout bounds the removal of all gone subscriptions of one Push.
const forgetTimeout = 5 * time.Second

// forget removes gone subscriptions by ID. If a device registered again
// meanwhile, that registration has another ID and stays.
func (s *Sender) forget(ctx context.Context, userID string, gone []*store.PushSubscription) {
	ctx, cancel := context.WithTimeout(ctx, forgetTimeout)
	defer cancel()
	for _, sub := range gone {
		err := s.store.DeletePushSubscription(ctx, sub.ID, sub.UserID)
		if err != nil && !errors.Is(err, store.ErrNotFound) {
			s.logger.Error("remove gone push subscription", "user_id", userID, "subscription", sub.ID, "error", err)
		}
	}
}

// Wait returns when no removal of gone subscriptions is running any more.
func (s *Sender) Wait() { s.cleanups.Wait() }
