package upstream

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/version"
)

// pingTimeout bounds the liveness check before a call on a reused session.
const pingTimeout = 10 * time.Second

// connect returns the current session and tools, connecting first if needed;
// fresh reports that this call opened the session. The network dial runs
// outside u.mu, so Close and readers never wait on it.
func (u *Upstream) connect(ctx context.Context) (sess *mcp.ClientSession, tools []mcp.Tool, fresh bool, err error) {
	if sess, tools, err := u.current(); sess != nil || err != nil {
		return sess, tools, false, err
	}
	dialing := u.dialSlot()
	select {
	case dialing <- struct{}{}:
	case <-ctx.Done():
		return nil, nil, false, fmt.Errorf("upstream %s: connect: %w", u.cfg.Name, ctx.Err())
	}
	defer func() { <-dialing }()
	if sess, tools, err := u.current(); sess != nil || err != nil {
		return sess, tools, false, err
	}
	client, sess, tools, err := u.dial(ctx)
	if err != nil {
		return nil, nil, false, err
	}
	u.mu.Lock()
	if u.closed {
		u.mu.Unlock()
		_ = sess.Close()
		return nil, nil, false, fmt.Errorf("upstream %s: %w", u.cfg.Name, ErrClosed)
	}
	u.client, u.session, u.tools = client, sess, tools
	u.mu.Unlock()
	u.logger.Info("upstream connected", "upstream", u.cfg.Name, "tools", len(tools))
	return sess, tools, true, nil
}

func (u *Upstream) current() (*mcp.ClientSession, []mcp.Tool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil, nil, fmt.Errorf("upstream %s: %w", u.cfg.Name, ErrClosed)
	}
	return u.session, u.tools, nil
}

func (u *Upstream) dialSlot() chan struct{} {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.dialing == nil {
		u.dialing = make(chan struct{}, 1)
	}
	return u.dialing
}

func (u *Upstream) dial(ctx context.Context) (*mcp.Client, *mcp.ClientSession, []mcp.Tool, error) {
	client := mcp.NewClient(version.Implementation(), nil)
	sess, err := client.Connect(ctx, u.transport(), nil)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("upstream %s: connect: %w", u.cfg.Name, err)
	}
	res, err := sess.ListTools(ctx, nil)
	if err != nil {
		_ = sess.Close()
		return nil, nil, nil, fmt.Errorf("upstream %s: list tools: %w", u.cfg.Name, err)
	}
	tools := make([]mcp.Tool, 0, len(res.Tools))
	for _, t := range res.Tools {
		tools = append(tools, *t)
	}
	return client, sess, tools, nil
}

// Close ends the upstream session (and a stdio child process), if any. A
// closed Upstream never reconnects.
func (u *Upstream) Close() error {
	u.mu.Lock()
	u.closed = true
	sess := u.session
	u.session, u.client, u.tools = nil, nil, nil
	u.mu.Unlock()
	if sess == nil {
		return nil
	}
	return sess.Close()
}

// Tools returns the upstream's tool list, connecting if needed.
func (u *Upstream) Tools(ctx context.Context) ([]mcp.Tool, error) {
	_, tools, _, err := u.connect(ctx)
	if err != nil {
		return nil, err
	}
	return append([]mcp.Tool(nil), tools...), nil
}

// Status reports whether the upstream is connected and how many tools it has.
func (u *Upstream) Status(ctx context.Context) (connected bool, tools int, err error) {
	sess, list, _, err := u.connect(ctx)
	return sess != nil, len(list), err
}

// Call forwards a tool call with the client's own raw arguments. A reused
// session is pinged first, so a session the upstream forgot (e.g. after a
// restart) is replaced before the call. The proxy never retries the call on a
// connection error; only an OAuth token refresh after HTTP 401 resends it.
func (u *Upstream) Call(ctx context.Context, name string, args json.RawMessage) (*mcp.CallToolResult, error) {
	params := &mcp.CallToolParams{Name: name}
	if len(args) > 0 {
		var m map[string]any
		if err := json.Unmarshal(args, &m); err != nil {
			return nil, fmt.Errorf("upstream %s: decode arguments: %w", u.cfg.Name, err)
		}
		params.Arguments = m
	}
	ctx, status := withCallStatus(ctx)
	sess, err := u.liveSession(ctx)
	if err != nil {
		return nil, status.wrap(err)
	}
	res, err := sess.CallTool(ctx, params)
	if err != nil {
		err = status.wrap(fmt.Errorf("upstream %s: call %s: %w", u.cfg.Name, name, err))
		if sessionGone(err) {
			u.drop(sess)
		}
		return nil, err
	}
	return res, nil
}

// liveSession returns a session that answered a ping, reconnecting once if
// the reused one did not. An upstream without ping support counts as alive.
func (u *Upstream) liveSession(ctx context.Context) (*mcp.ClientSession, error) {
	sess, _, fresh, err := u.connect(ctx)
	if err != nil || fresh {
		return sess, err
	}
	pctx, cancel := context.WithTimeout(ctx, pingTimeout)
	perr := sess.Ping(pctx, nil)
	cancel()
	if perr == nil || pingUnsupported(perr) {
		return sess, nil
	}
	if ctx.Err() != nil {
		return nil, fmt.Errorf("upstream %s: ping: %w", u.cfg.Name, ctx.Err())
	}
	u.logger.Info("upstream session lost, reconnecting", "upstream", u.cfg.Name, "reason", FailureReason(perr))
	u.drop(sess)
	sess, _, _, err = u.connect(ctx)
	return sess, err
}

func pingUnsupported(err error) bool {
	var werr *jsonrpc.Error
	return errors.As(err, &werr) && werr.Code == jsonrpc.CodeMethodNotFound
}

// drop forgets sess if it is still the current session, so the next call
// reconnects; a session another caller already replaced stays untouched. The
// SDK close can wait for stuck calls, so it runs in the background.
func (u *Upstream) drop(sess *mcp.ClientSession) {
	u.mu.Lock()
	if u.session != sess {
		u.mu.Unlock()
		return
	}
	u.session, u.client, u.tools = nil, nil, nil
	u.mu.Unlock()
	go func() { _ = sess.Close() }()
}
