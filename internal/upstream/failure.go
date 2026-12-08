package upstream

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// ErrAuthRejected marks a call whose last upstream HTTP answer was a 401/403.
var ErrAuthRejected = errors.New("upstream: authentication rejected")

// Failure reasons are short, secret-free categories safe to show to a client.
const (
	ReasonAuth    = "authentication rejected (HTTP 401/403)"
	ReasonClosed  = "connection closed"
	ReasonTimeout = "timed out"
	ReasonOther   = "see the proxy log"
)

// FailureReason maps a failed Call error to a client-safe category. It never
// includes URLs, headers, or payloads.
func FailureReason(err error) string {
	switch {
	case errors.Is(err, ErrAuthRejected):
		return ReasonAuth
	case sessionGone(err):
		return ReasonClosed
	case errors.Is(err, context.DeadlineExceeded):
		return ReasonTimeout
	default:
		return ReasonOther
	}
}

// sessionGone reports that the upstream session is unusable: the server
// forgot it (HTTP 404) or the connection closed.
func sessionGone(err error) bool {
	return errors.Is(err, mcp.ErrSessionMissing) || errors.Is(err, mcp.ErrConnectionClosed)
}

type callStatusKey struct{}

// callStatus records the HTTP status of the requests one Call sends; the
// SDK issues them with the call's context.
type callStatus struct{ authRejected atomic.Bool }

func withCallStatus(ctx context.Context) (context.Context, *callStatus) {
	cs := &callStatus{}
	return context.WithValue(ctx, callStatusKey{}, cs), cs
}

func noteStatus(ctx context.Context, code int) {
	if cs, ok := ctx.Value(callStatusKey{}).(*callStatus); ok {
		cs.authRejected.Store(code == http.StatusUnauthorized || code == http.StatusForbidden)
	}
}

func (cs *callStatus) wrap(err error) error {
	if cs.authRejected.Load() {
		return fmt.Errorf("%w: %w", ErrAuthRejected, err)
	}
	return err
}
