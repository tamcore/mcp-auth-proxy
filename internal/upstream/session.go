package upstream

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/scrub"
	"github.com/tamcore/mcp-auth-proxy/internal/version"
)

const (
	// pingTimeout bounds the liveness check before a call on a reused session.
	pingTimeout = 10 * time.Second
	// sessionlessProtocol is the first protocol version without sessions and
	// without ping.
	sessionlessProtocol = "2026-07-28"
)

func sessionless(sess *mcp.ClientSession) bool {
	res := sess.InitializeResult()
	return res != nil && res.ProtocolVersion >= sessionlessProtocol
}

// connect returns the current session and tools, connecting first if needed;
// fresh reports that this call opened the session. The network dial runs
// outside u.mu, so Close and readers never wait on it.
func (u *Upstream) connect(ctx context.Context) (sess *mcp.ClientSession, tools []mcp.Tool, fresh bool, err error) {
	if sess, tools, err := u.current(); sess != nil || err != nil {
		return sess, tools, false, err
	}
	release, err := u.acquireDial(ctx)
	if err != nil {
		return nil, nil, false, err
	}
	defer release()
	dctx, cancel := context.WithCancel(ctx)
	defer cancel()
	if sess, tools, err := u.startDial(cancel); sess != nil || err != nil {
		return sess, tools, false, err
	}
	client, sess, tools, proc, err := u.dial(dctx)
	u.mu.Lock()
	u.cancelDial = nil
	closed := u.closed
	if err == nil && !closed {
		u.client, u.session, u.tools, u.child = client, sess, tools, proc
		u.toolsAt = time.Now()
		u.gen++
	}
	u.mu.Unlock()
	switch {
	case closed:
		if sess != nil {
			_ = proc.close(sess)
		}
		return nil, nil, false, fmt.Errorf("upstream %s: %w", u.cfg.Name, ErrClosed)
	case err != nil:
		return nil, nil, false, err
	}
	u.logger.Info("upstream connected", "upstream", u.cfg.Name, "tools", len(tools))
	return sess, tools, true, nil
}

// startDial registers the dial's cancel func, unless the upstream is closed or
// another caller connected meanwhile.
func (u *Upstream) startDial(cancel context.CancelFunc) (*mcp.ClientSession, []mcp.Tool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil, nil, fmt.Errorf("upstream %s: %w", u.cfg.Name, ErrClosed)
	}
	if u.session == nil {
		u.cancelDial = cancel
	}
	return u.session, u.tools, nil
}

func (u *Upstream) current() (*mcp.ClientSession, []mcp.Tool, error) {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.closed {
		return nil, nil, fmt.Errorf("upstream %s: %w", u.cfg.Name, ErrClosed)
	}
	return u.session, u.tools, nil
}

// acquireDial takes the single dial slot; it gives up when ctx ends or the
// upstream closes.
func (u *Upstream) acquireDial(ctx context.Context) (release func(), err error) {
	u.mu.Lock()
	dialing, done := u.slotsLocked()
	u.mu.Unlock()
	select {
	case dialing <- struct{}{}:
		return func() { <-dialing }, nil
	case <-done:
		return nil, fmt.Errorf("upstream %s: %w", u.cfg.Name, ErrClosed)
	case <-ctx.Done():
		return nil, fmt.Errorf("upstream %s: connect: %w", u.cfg.Name, ctx.Err())
	}
}

func (u *Upstream) slotsLocked() (dialing, done chan struct{}) {
	if u.dialing == nil {
		u.dialing, u.done = make(chan struct{}, 1), make(chan struct{})
	}
	return u.dialing, u.done
}

func (u *Upstream) dial(ctx context.Context) (*mcp.Client, *mcp.ClientSession, []mcp.Tool, *child, error) {
	ctx, status := statusOf(ctx)
	client := mcp.NewClient(version.Implementation(), nil)
	transport, proc, err := u.transport()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	sess, err := client.Connect(ctx, transport, nil)
	if err != nil {
		proc.end(true)
		return nil, nil, nil, nil, fmt.Errorf("upstream %s: connect: %w", u.cfg.Name, status.describe(err))
	}
	tools, err := listTools(ctx, sess, cmp.Or(u.toolListBudget, maxToolListBytes))
	if err != nil {
		_ = proc.close(sess)
		return nil, nil, nil, nil, fmt.Errorf("upstream %s: list tools: %w", u.cfg.Name, status.describe(err))
	}
	return client, sess, tools, proc, nil
}

const (
	// maxToolPages stops an upstream that never ends its tool list.
	maxToolPages = 1000
	// maxToolListBytes caps what one discovery keeps: the JSON size of the
	// tools and the cursors, over all pages.
	maxToolListBytes = maxResponseBytes
)

// listTools reads every page of the tool list; any failure drops all of it,
// so an incomplete list is never used. The SDK iterator follows a repeated
// cursor forever, hence the loop here.
func listTools(ctx context.Context, sess *mcp.ClientSession, budget int) ([]mcp.Tool, error) {
	tools := []mcp.Tool{}
	params := &mcp.ListToolsParams{}
	seen := map[string]bool{}
	size := 0
	for range maxToolPages {
		res, err := sess.ListTools(ctx, params)
		if err != nil {
			return nil, err
		}
		page, err := json.Marshal(res.Tools)
		if err != nil {
			return nil, err
		}
		if size += len(page) + len(res.NextCursor); size > budget {
			return nil, listError(fmt.Sprintf("list is larger than %d bytes", budget))
		}
		for _, t := range res.Tools {
			tools = append(tools, *t)
		}
		if res.NextCursor == "" {
			return tools, nil
		}
		if seen[res.NextCursor] {
			return nil, listError("upstream repeated a page cursor")
		}
		seen[res.NextCursor] = true
		params = &mcp.ListToolsParams{Cursor: res.NextCursor}
	}
	return nil, listError(fmt.Sprintf("list has more than %d pages", maxToolPages))
}

// Close ends the upstream session (and a stdio child process), if any. A
// closed Upstream never reconnects.
func (u *Upstream) Close() error { return u.BeginClose()() }

// BeginClose closes u for new calls. The returned func ends the session: it
// waits for running calls, at a stdio server for a limited time.
func (u *Upstream) BeginClose() func() error {
	u.mu.Lock()
	if !u.closed {
		u.closed = true
		_, done := u.slotsLocked()
		close(done)
	}
	cancel, sess, proc := u.cancelDial, u.session, u.child
	u.session, u.client, u.tools, u.child = nil, nil, nil, nil
	u.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if sess == nil {
		return func() error { return nil }
	}
	return func() error { return proc.close(sess) }
}

// Tools returns the upstream's tool list, connecting if needed.
func (u *Upstream) Tools(ctx context.Context) ([]mcp.Tool, error) {
	tools, _, err := u.ToolSet(ctx)
	return tools, err
}

// ToolSet returns the tool list and the generation it came from, connecting
// if needed.
func (u *Upstream) ToolSet(ctx context.Context) ([]mcp.Tool, uint64, error) {
	if _, _, _, err := u.connect(ctx); err != nil {
		return nil, 0, err
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.session == nil {
		return nil, 0, fmt.Errorf("upstream %s: not connected", u.cfg.Name)
	}
	return append([]mcp.Tool(nil), u.tools...), u.gen, nil
}

// Generation changes whenever the session is replaced or dropped, i.e. when
// the tool list may change.
func (u *Upstream) Generation() uint64 {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.gen
}

// Status reports whether the upstream is connected and how many tools it has.
func (u *Upstream) Status(ctx context.Context) (connected bool, tools int, err error) {
	sess, list, _, err := u.connect(ctx)
	return sess != nil, len(list), err
}

// ErrReadOnlyChanged means the current session cannot confirm the tool's
// read-only hint. No tool call was sent.
var ErrReadOnlyChanged = errors.New("upstream: read-only hint no longer confirmed")

type readOnlyKey struct{}

// RequireReadOnly asks Call to verify the hint again after any reconnect.
func RequireReadOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, readOnlyKey{}, true)
}

// Check the catalogue for this exact session, including any background refresh.
// Conflicting entries for the same name cannot establish a read-only hint.
func (u *Upstream) readOnly(sess *mcp.ClientSession, name string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.session != sess {
		return false
	}
	found := false
	for i := range u.tools {
		t := &u.tools[i]
		if t.Name == name {
			if t.Annotations == nil || !t.Annotations.ReadOnlyHint {
				return false
			}
			found = true
		}
	}
	return found
}

// Call forwards a tool call with the client's own raw arguments. A reused
// session is pinged first, if its protocol has sessions, so a session the upstream forgot (e.g. after a
// restart) is replaced before the call. The proxy never retries the call on a
// connection error; only an OAuth token refresh after HTTP 401 resends it.
func (u *Upstream) Call(ctx context.Context, name string, args json.RawMessage) (*mcp.CallToolResult, error) {
	params := &mcp.CallToolParams{Name: name}
	if len(args) > 0 {
		var m map[string]json.RawMessage
		if err := json.Unmarshal(args, &m); err != nil {
			return nil, fmt.Errorf("upstream %s: decode arguments: %w", u.cfg.Name, err)
		}
		params.Arguments = args // raw: decoding would round numbers to float64
	}
	sess, lstatus, err := u.liveSession(ctx)
	if err != nil {
		return nil, lstatus.wrap(ctx, err)
	}
	if u.cfg.URL == "" {
		defer whenDone(ctx, func() { u.watchChild(sess) })()
	}
	cctx, status := withCallStatus(ctx)
	if ctx.Value(readOnlyKey{}) == true && !u.readOnly(sess, name) {
		return nil, ErrReadOnlyChanged
	}
	res, err := sess.CallTool(cctx, params)
	if err != nil {
		err = status.wrap(ctx, fmt.Errorf("upstream %s: call %s: %w", u.cfg.Name, name, status.describe(err)))
		if ctx.Err() == nil && status.lost(err) {
			err = fmt.Errorf("%w: %w", mcp.ErrSessionMissing, err)
		}
		// Without a ping, only a failed call shows that the upstream changed.
		if sessionGone(err) || (ctx.Err() == nil && sessionless(sess)) {
			u.drop(sess)
		}
		return nil, err
	}
	return res, nil
}

// liveSession returns a session that answered a ping, reconnecting once if
// the reused one did not, and the status of the requests that connected it.
// An upstream without ping support counts as alive, and one without sessions is
// not pinged, because it has none to lose. Stdio upstreams are not
// pinged here: a dead child closes the connection, and watchChild finds one that
// hangs.
func (u *Upstream) liveSession(ctx context.Context) (*mcp.ClientSession, *callStatus, error) {
	cctx, status := withCallStatus(ctx)
	sess, _, fresh, err := u.connect(cctx)
	if err != nil || fresh || u.cfg.URL == "" || sessionless(sess) {
		return sess, status, err
	}
	pctx, cancel := context.WithTimeout(ctx, u.pingWait())
	pctx, pstatus := withCallStatus(pctx)
	perr := sess.Ping(pctx, nil)
	deadline := pctx.Err() // before cancel: a late status of this ping must not mask its timeout
	code := pstatus.code.Load()
	cancel()
	if perr == nil || methodNotFound(perr) {
		return sess, status, nil
	}
	if ctx.Err() != nil {
		return nil, status, fmt.Errorf("upstream %s: ping: %w", u.cfg.Name, ctx.Err())
	}
	perr = pstatus.describe(perr)
	switch {
	case deadline != nil:
		perr = fmt.Errorf("%w: %w", deadline, perr)
	case pstatus.lost(perr):
		perr = fmt.Errorf("%w: %w", mcp.ErrSessionMissing, perr)
	default:
		perr = pstatus.wrap(ctx, perr)
	}
	u.logger.Info("upstream session lost, reconnecting", "upstream", u.cfg.Name,
		"reason", FailureReason(perr), "status", code, "error", scrub.Error(perr))
	u.drop(sess)
	rctx, status := withCallStatus(ctx)
	sess, _, _, err = u.connect(rctx)
	return sess, status, err
}

func methodNotFound(err error) bool {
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
	proc := u.child
	u.session, u.client, u.tools, u.child = nil, nil, nil, nil
	u.gen++
	u.mu.Unlock()
	go func() { _ = proc.close(sess) }()
}

func (u *Upstream) pingWait() time.Duration {
	if u.pingTimeout > 0 {
		return u.pingTimeout
	}
	return pingTimeout
}
