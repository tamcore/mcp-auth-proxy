package scrub

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"syscall"

	"github.com/tamcore/mcp-auth-proxy/internal/egress"
)

// StatusError is an answer with an unexpected HTTP status. It has no text of
// the server.
type StatusError int

func (e StatusError) Error() string {
	if text := http.StatusText(int(e)); text != "" {
		return fmt.Sprintf("it answered %d %s", int(e), text)
	}
	return fmt.Sprintf("it answered %d", int(e))
}

// ConnectionFailed is the Cause of an error without a known category.
const ConnectionFailed = "the connection failed"

// Cause says for a page why a request to a server failed. It names one of a few
// categories and never repeats the error.
func Cause(err error) string {
	if status, ok := errors.AsType[StatusError](err); ok {
		return status.Error()
	}
	if errors.Is(err, egress.ErrNotPublic) {
		return "its address is not public, and the proxy does not allow it"
	}
	if errors.Is(err, context.Canceled) {
		return "the request was cancelled"
	}
	if netErr, ok := errors.AsType[net.Error](err); ok && netErr.Timeout() {
		return "it did not answer in time"
	}
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return "its name was not found"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "it refused the connection"
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return "its certificate is not valid"
	}
	return ConnectionFailed
}
