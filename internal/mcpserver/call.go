package mcpserver

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// maxCallTime ends a call that an upstream never answers while its client
// still waits.
const maxCallTime = 30 * time.Minute

type requestKey struct{}

// WithRequest ties the tool calls of an HTTP request to ctx, the context of
// that request. The SDK hands on the values of the context, but not its end.
func WithRequest(ctx context.Context) context.Context {
	return context.WithValue(ctx, requestKey{}, ctx)
}

// callUpstream returns when the call is answered, its client leaves or its time
// is over. The SDK can take some seconds longer to cancel the call at a stalled
// upstream; nobody waits for that.
func (p *Proxy) callUpstream(ctx context.Context, key *store.Key,
	upstreamName, toolName string, args json.RawMessage) (*mcp.CallToolResult, error) {
	ctx, cancel := context.WithTimeout(ctx, p.callTimeout)
	defer cancel()
	if request, ok := ctx.Value(requestKey{}).(context.Context); ok {
		defer context.AfterFunc(request, cancel)()
	}
	type answer struct {
		res *mcp.CallToolResult
		err error
	}
	answers := make(chan answer, 1)
	go func() {
		var a answer
		a.err = p.useUpstream(ctx, key, upstreamName, func(u *upstream.Upstream) (err error) {
			a.res, err = u.Call(ctx, toolName, args)
			return err
		})
		answers <- a
	}()
	select {
	case a := <-answers:
		return a.res, a.err
	case <-ctx.Done():
		return nil, fmt.Errorf("mcpserver: call %s on %s: %w", toolName, upstreamName, ctx.Err())
	}
}
