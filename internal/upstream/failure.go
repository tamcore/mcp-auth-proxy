package upstream

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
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
// forgot it (HTTP 404), the connection closed, or a stdio child exited (EOF).
func sessionGone(err error) bool {
	return errors.Is(err, mcp.ErrSessionMissing) || errors.Is(err, mcp.ErrConnectionClosed) ||
		errors.Is(err, io.EOF)
}

type callStatusKey struct{}

// callStatus records the HTTP status of the last request one Call sent; the
// SDK issues them with the call's context.
type callStatus struct {
	code       atomic.Int32
	beforeSend func() error // set only on a tool call, before handing it to the SDK
}

func withCallStatus(ctx context.Context) (context.Context, *callStatus) {
	cs := &callStatus{}
	return context.WithValue(ctx, callStatusKey{}, cs), cs
}

// noteStatus skips DELETE: the SDK's session cleanup must not mask the
// status of the request that failed.
func noteStatus(req *http.Request, code int) {
	if req.Method == http.MethodDelete {
		return
	}
	if cs, ok := req.Context().Value(callStatusKey{}).(*callStatus); ok {
		cs.code.Store(int32(code))
	}
}

// wrap marks err as ErrAuthRejected when the last HTTP status was 401/403. An
// ended ctx wins: late requests (e.g. the SDK's cancel notice) must not turn a
// timeout into an auth failure.
func (cs *callStatus) wrap(ctx context.Context, err error) error {
	if cerr := ctx.Err(); cerr != nil {
		if errors.Is(err, cerr) {
			return err
		}
		return fmt.Errorf("%w: %w", cerr, err)
	}
	switch cs.code.Load() {
	case http.StatusUnauthorized, http.StatusForbidden:
		return fmt.Errorf("%w: %w", ErrAuthRejected, err)
	default:
		return err
	}
}

// lost reports a 404 that is not a per-request "method not found", i.e. the
// upstream no longer knows the session.
func (cs *callStatus) lost(err error) bool {
	return cs.code.Load() == http.StatusNotFound && !methodNotFound(err)
}

// The SDK closes the streamable transport on a plain non-2xx response
// even without a session ID. Its transient statuses and JSON-RPC errors
// reject just one request, so keep the browsing cache for those.
func (cs *callStatus) listConnectionLost(err error) bool {
	if sessionGone(err) || cs.lost(err) {
		return true
	}
	code := cs.code.Load()
	switch code {
	case 0, http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway,
		http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return false
	}
	_, rpc := errors.AsType[*jsonrpc.Error](err)
	return code/100 != 2 && !rpc
}
