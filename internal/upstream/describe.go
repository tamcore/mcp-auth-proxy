package upstream

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os/exec"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/tamcore/mcp-auth-proxy/internal/scrub"
)

// listError is a problem of a tool list that listTools found itself.
type listError string

func (e listError) Error() string { return string(e) }

// describedError shows a category in place of the text of err. That text can
// have the path of a program or anything that a server sent.
type describedError struct {
	category string
	status   int
	err      error
}

func (e *describedError) Error() string { return e.category }
func (e *describedError) Unwrap() error { return e.err }

// Is lets the portal distinguish an HTTP refusal from a transport error
// without parsing or displaying the upstream's response.
func (e *describedError) Is(target error) bool {
	return e.status >= http.StatusBadRequest && target == scrub.StatusError(e.status)
}

// describe replaces the text of err by a category, with the HTTP status or the
// RPC code of the server if there is one.
func (cs *callStatus) describe(err error) error {
	status := int(cs.code.Load())
	return &describedError{category: category(err, status), status: status, err: err}
}

// sdkRejected is the code of an error that the SDK makes itself when a request
// or its answer fails in the transport.
const sdkRejected = -32005

func category(err error, status int) string {
	if e, ok := errors.AsType[listError](err); ok {
		return e.Error()
	}
	_, noProgram := errors.AsType[*exec.Error](err)
	if _, noFile := errors.AsType[*fs.PathError](err); noProgram || noFile {
		return "its program could not be started"
	}
	if cause := scrub.Cause(err); cause != scrub.ConnectionFailed {
		return cause
	}
	if status >= http.StatusBadRequest {
		return scrub.StatusError(status).Error()
	}
	if e, ok := errors.AsType[*jsonrpc.Error](err); ok && e.Code != sdkRejected {
		return fmt.Sprintf("it answered with RPC error %d", e.Code)
	}
	switch {
	case status >= http.StatusOK:
		return "its answer is not valid"
	case sessionGone(err):
		return "it closed the connection"
	default:
		return scrub.ConnectionFailed
	}
}

// statusOf returns the status that ctx collects already, or a new one.
func statusOf(ctx context.Context) (context.Context, *callStatus) {
	if cs, ok := ctx.Value(callStatusKey{}).(*callStatus); ok {
		return ctx, cs
	}
	return withCallStatus(ctx)
}
