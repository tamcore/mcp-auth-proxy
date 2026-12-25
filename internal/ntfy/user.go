package ntfy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/egress"
	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/scrub"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/webpush"
)

// ErrNoTarget means the key's owner has not configured a push target.
var ErrNoTarget = errors.New("ntfy: no push target configured")

// DevicePusher delivers a challenge to a user's Web Push subscriptions and
// returns how many devices took it.
type DevicePusher interface {
	Push(ctx context.Context, userID string, p webpush.Payload) (webpush.Report, error)
}

// UserNotifier pushes a challenge to the push target of the key's owner and
// to their subscribed devices. Keys without an owner (created via the CLI)
// fall back to the log.
type UserNotifier struct {
	store     *store.Store
	client    *http.Client
	logger    *slog.Logger
	devices   DevicePusher
	approveFn func(id string) string
	denyFn    func(id string) string
	timeout   time.Duration
}

// notifyTimeout bounds all channels of one notification together; the blocked
// tool call waits for it.
const notifyTimeout = 10 * time.Second

// WithDevices also pushes every challenge to the owner's subscribed devices.
func (n *UserNotifier) WithDevices(d DevicePusher) *UserNotifier {
	n.devices = d
	return n
}

// NewUserNotifier builds the gate notifier. approveFn/denyFn produce the
// signed button URLs for a challenge id.
func NewUserNotifier(st *store.Store, client *http.Client, logger *slog.Logger,
	approveFn, denyFn func(id string) string) *UserNotifier {
	if logger == nil {
		logger = slog.Default()
	}
	return &UserNotifier{store: st, client: client, logger: logger, approveFn: approveFn, denyFn: denyFn,
		timeout: notifyTimeout}
}

// Notify sends the challenge push to the owner's devices and ntfy target at the
// same time, so that neither waits for the other. It fails only if no channel
// took the message. The plaintext code rides only in this message and in
// memory.
func (n *UserNotifier) Notify(ctx context.Context, ch *store.Challenge, keyLabel string) (gate.Delivery, error) {
	m := challengeMessage(ch, keyLabel, n.approveFn, n.denyFn)
	key, err := n.store.KeyByID(ctx, ch.KeyID)
	if err != nil {
		return gate.Delivery{Failed: []string{"internal error"}}, err
	}
	if key.UserID == nil {
		return gate.Delivery{Sent: []string{"the service log"}}, NewLogPublisher(n.logger).Publish(ctx, m)
	}
	ctx, cancel := context.WithTimeout(ctx, n.timeout)
	defer cancel()
	devices := make(chan gate.Delivery, 1)
	go func() { devices <- n.pushDevices(ctx, *key.UserID, ch, m) }()
	var d gate.Delivery
	err = n.publish(ctx, *key.UserID, m)
	switch {
	case err == nil:
		d.Sent = append(d.Sent, "ntfy")
	case !errors.Is(err, ErrNoTarget):
		d.Failed = append(d.Failed, "ntfy")
	}
	pushed := <-devices
	d.Sent, d.Failed = append(d.Sent, pushed.Sent...), append(d.Failed, pushed.Failed...)
	switch {
	case len(d.Sent) > 0:
		return d, nil // failures of the other channel were logged
	case len(d.Failed) == 0:
		n.logger.Info("no notification channel set up; code only in the portal",
			"user_id", *key.UserID, "key", key.ID)
	case errors.Is(err, ErrNoTarget):
		err = errDevices
	}
	return d, err
}

// errDevices means that no device took the message and there is no ntfy target.
var errDevices = errors.New("ntfy: no device took the notification")

// publish sends m to the user's ntfy target, or returns ErrNoTarget.
func (n *UserNotifier) publish(ctx context.Context, userID string, m Message) error {
	target, err := n.store.GetUserNotify(ctx, userID)
	if errors.Is(err, store.ErrNotFound) {
		return ErrNoTarget
	}
	if err != nil {
		n.logger.Error("load push target", "user_id", userID, "error", err)
		return err
	}
	m.Topic = target.Topic
	return NewHTTPPublisher(target.URL, target.Token, n.client, n.logger).Publish(ctx, m)
}

// pushDevices sends m to the user's devices; failures are logged, since ntfy
// and the portal still carry the code.
func (n *UserNotifier) pushDevices(ctx context.Context, userID string, ch *store.Challenge, m Message) gate.Delivery {
	var d gate.Delivery
	if n.devices == nil {
		return d
	}
	report, err := n.devices.Push(ctx, userID, webpush.Payload{Title: m.Title, Body: m.Message,
		Approve: n.approveFn(ch.ID), Deny: n.denyFn(ch.ID), Server: ch.Server})
	if err != nil {
		n.logger.Warn("web push failed", "user_id", userID, "reached", report.Sent, "error", scrub.Error(err))
	}
	d.Sent, d.Failed = deviceCount(report.Sent), deviceCount(report.Failed)
	if err != nil && report == (webpush.Report{}) {
		d.Failed = []string{"your devices"} // it is not known which ones there are
	}
	return d
}

func deviceCount(n int) []string {
	switch n {
	case 0:
		return nil
	case 1:
		return []string{"1 device"}
	}
	return []string{fmt.Sprintf("%d devices", n)}
}

// expiryText names the lifetime and the end with its date and zone, because a
// phone may show the message in another zone or later.
func expiryText(ch *store.Challenge) string {
	end := ch.ExpiresAt.UTC().Format("2006-01-02 15:04:05 UTC")
	life := ch.ExpiresAt.Sub(ch.CreatedAt).Round(time.Second)
	if ch.CreatedAt.IsZero() || life <= 0 {
		return end
	}
	if life%time.Minute == 0 {
		return fmt.Sprintf("%d min after it was sent, at %s", life/time.Minute, end)
	}
	return fmt.Sprintf("%s after it was sent, at %s", life, end)
}

func challengeMessage(ch *store.Challenge, keyLabel string, approveFn, denyFn func(string) string) Message {
	return Message{
		Title: "MCP auth request",
		Message: fmt.Sprintf("Key %q wants to call tool %q. One-time code: %s (expires %s). "+
			"The code and Approve allow the server %q only.",
			keyLabel, ch.ToolName, ch.PendingOTP, expiryText(ch), ch.Server),
		Actions: []Action{
			{Action: actionHTTP, Label: "Approve", Method: http.MethodPost, URL: approveFn(ch.ID), Clear: true},
			{Action: actionHTTP, Label: "Deny", Method: http.MethodPost, URL: denyFn(ch.ID), Clear: true},
		},
	}
}

const (
	validateTimeout = 10 * time.Second
	actionHTTP      = "http"
)

// Validate checks a user-entered push target: an https ntfy base URL (plain
// http only for loopback hosts) that answers /v1/health, and a topic the
// token may publish to, proven by sending a test push. It returns the
// normalized base URL. Its errors are made for the page.
func Validate(ctx context.Context, client *http.Client, rawURL, topic, token string) (string, error) {
	base, err := baseURL(rawURL)
	if err != nil {
		return "", err
	}
	if !regexp.MustCompile(`^[-_A-Za-z0-9]{1,64}$`).MatchString(topic) {
		return "", errors.New("topic must be 1-64 letters, digits, - or _")
	}
	if client == nil {
		client = &http.Client{Timeout: validateTimeout}
	}
	client = egress.WithoutRedirects(client)
	if err := checkHealth(ctx, client, base); err != nil {
		return "", err
	}
	quiet := slog.New(slog.DiscardHandler)
	test := Message{Topic: topic, Title: "mcp-auth-proxy", Message: "Push notifications for your MCP keys are set up."}
	if err := NewHTTPPublisher(base, token, client, quiet).Publish(ctx, test); err != nil {
		return "", fmt.Errorf("test push failed: %s", scrub.Cause(err))
	}
	return base, nil
}

func baseURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", errors.New("enter the ntfy server's base URL, e.g. https://ntfy.sh")
	}
	if u.Scheme != "https" && (u.Scheme != actionHTTP || !isLoopback(u.Hostname())) {
		return "", errors.New("the ntfy URL must use https")
	}
	host := strings.ToLower(u.Host)
	if u.Port() == map[string]string{"https": "443", actionHTTP: "80"}[u.Scheme] {
		host = strings.TrimSuffix(host, ":"+u.Port())
	}
	return u.Scheme + "://" + host + strings.TrimRight(u.Path, "/"), nil
}

// SameServer reports whether two ntfy base URLs name the same server and
// path, apart from case, a default port and a trailing slash.
func SameServer(a, b string) bool {
	na, errA := baseURL(a)
	nb, errB := baseURL(b)
	return errA == nil && errB == nil && na == nb
}

func isLoopback(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func checkHealth(ctx context.Context, client *http.Client, base string) error {
	notNtfy := fmt.Errorf("%s is not an ntfy server (no healthy /v1/health)", scrub.URL(base))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/v1/health", nil)
	if err != nil {
		return notNtfy
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("could not reach %s: %s", scrub.URL(base), scrub.Cause(err))
	}
	defer func() { _ = resp.Body.Close() }()
	var health struct {
		Healthy bool `json:"healthy"`
	}
	if resp.StatusCode == http.StatusNotFound {
		return fmt.Errorf("%w: %w", notNtfy, scrub.StatusError(resp.StatusCode))
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s failed its health check: %w", scrub.URL(base), scrub.StatusError(resp.StatusCode))
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if json.Unmarshal(body, &health) != nil || !health.Healthy {
		return notNtfy
	}
	return nil
}
