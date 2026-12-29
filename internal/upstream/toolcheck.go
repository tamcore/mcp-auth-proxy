package upstream

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	// toolsAge is how old a tool list may get before it is read again.
	toolsAge = 5 * time.Minute
	// A schedule may rely on a hint for much less time than a client can
	// browse a cached list, even if the upstream has no sessions.
	hintAge = time.Minute
	// toolsCheckTime bounds reading it again.
	toolsCheckTime = 15 * time.Second
)

// The proxy caches the whole catalogue. A second, per-page TTL in the SDK
// could make a refresh confirm yesterday's hints without a request. Disable
// that TTL before the SDK caches each result, including on initial connect.
func freshToolPages(next mcp.MethodHandler) mcp.MethodHandler {
	return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
		result, err := next(ctx, method, req)
		if page, ok := result.(*mcp.ListToolsResult); ok && page != nil {
			page.TTLMs = 0
		}
		return result, err
	}
}

// CheckTools refreshes an old list in the background. Failed attempts also
// space out these checks, but never extend the lifetime of a read-only hint.
func (u *Upstream) CheckTools() {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.session != nil && time.Since(u.checkedAt) >= cmp.Or(u.toolsAge, toolsAge) {
		u.startCheckLocked(context.Background())
	}
}

// confirmReadOnly waits for discovery only when needed. The SDK may take
// longer to cancel than the caller can wait. Recheck the session, age and
// hint together after the wait, including on an unchanged list.
func (u *Upstream) confirmReadOnly(ctx context.Context, sess *mcp.ClientSession, name string) bool {
	u.mu.Lock()
	if u.session != sess || ctx.Err() != nil {
		u.mu.Unlock()
		return false
	}
	if time.Since(u.toolsAt) < hintAge {
		u.mu.Unlock()
		return u.readOnly(sess, name)
	}
	done := u.startCheckLocked(ctx)
	u.mu.Unlock()
	select {
	case <-done:
		return ctx.Err() == nil && u.readOnly(sess, name)
	case <-ctx.Done():
		return false
	}
}

// One check per session serves background readers and calls alike. A
// replacement session has its own check, so a late answer cannot win.
func (u *Upstream) startCheckLocked(ctx context.Context) chan struct{} {
	if u.checking == nil {
		u.checkedAt = time.Now()
		u.checking = make(chan struct{})
		go u.checkTools(ctx, u.session, u.tools, u.checking)
	}
	return u.checking
}

func (u *Upstream) checkTools(ctx context.Context, sess *mcp.ClientSession, old []mcp.Tool, done chan struct{}) {
	defer close(done)
	ctx, cancel := context.WithTimeout(ctx, toolsCheckTime)
	defer cancel()
	if u.cfg.URL == "" {
		defer whenDone(ctx, func() { u.watchChild(sess) })()
	}
	// A plain HTTP 404 also closes a stateless SDK connection, without
	// returning ErrSessionMissing. Track it as we do for a failed ping.
	ctx, status := withCallStatus(ctx)
	tools, err := listTools(ctx, sess, cmp.Or(u.toolListBudget, maxToolListBytes))
	if err != nil && (sessionGone(err) || status.lost(err)) {
		u.drop(sess) // neither stdio nor stateless HTTP gets a pre-call ping
		return
	}
	changed := err == nil && !sameTools(old, tools)
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.session != sess {
		return
	}
	u.checking = nil
	if err = cmp.Or(err, ctx.Err()); err != nil {
		u.logger.Warn("read the tool list again", "upstream", u.cfg.Name, "error", category(err, 0))
		return
	}
	u.toolsAt = time.Now()
	if changed {
		u.tools = tools
		u.gen++
		u.logger.Info("upstream changed its tools", "upstream", u.cfg.Name, "tools", len(tools))
	}
}

func sameTools(a, b []mcp.Tool) bool {
	before, err := json.Marshal(a)
	if err != nil {
		return false
	}
	after, err := json.Marshal(b)
	return err == nil && bytes.Equal(before, after)
}
