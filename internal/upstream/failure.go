package upstream

import (
	"context"
	"errors"
	"net/http"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Failure reasons are short, secret-free categories safe to show to a client.
const (
	ReasonAuth    = "authentication rejected (HTTP 401/403)"
	ReasonClosed  = "connection closed"
	ReasonTimeout = "timed out"
	ReasonOther   = "see the proxy log"
)

// FailureReason maps a failed Call error to a client-safe category. It never
// includes URLs, headers, or payloads.
func (u *Upstream) FailureReason(err error) string {
	switch {
	case u.authRejected.Load():
		return ReasonAuth
	case sessionGone(err):
		return ReasonClosed
	case errors.Is(err, context.DeadlineExceeded):
		return ReasonTimeout
	default:
		return ReasonOther
	}
}

func (u *Upstream) noteStatus(code int) {
	u.authRejected.Store(code == http.StatusUnauthorized || code == http.StatusForbidden)
}

// sessionGone reports that the upstream session is unusable: the server
// forgot it (HTTP 404) or the connection closed.
func sessionGone(err error) bool {
	return errors.Is(err, mcp.ErrSessionMissing) || errors.Is(err, mcp.ErrConnectionClosed)
}
