package upstream

import (
	"context"
	"errors"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// ErrScheduleClosed means the grant expired before dispatch. Nothing was sent.
var ErrScheduleClosed = errors.New("upstream: schedule no longer active")

type scheduleKey struct{}

// DuringSchedule asks Call to recheck the window after any reconnect or
// discovery wait, just before sending the call.
func DuringSchedule(ctx context.Context, s store.Schedule) context.Context {
	if s.ReadOnly {
		ctx = RequireReadOnly(ctx)
	}
	return context.WithValue(ctx, scheduleKey{}, s)
}

// ErrReadOnlyChanged means the current session cannot confirm the tool's
// read-only hint. No tool call was sent.
var ErrReadOnlyChanged = errors.New("upstream: read-only hint no longer confirmed")

type readOnlyKey struct{}

// RequireReadOnly asks Call to confirm the hint on a recent list from the live session.
func RequireReadOnly(ctx context.Context) context.Context {
	return context.WithValue(ctx, readOnlyKey{}, true)
}

// Limit the hint check, including any reconnect, without shortening the
// actual tool call. An unavailable list cannot establish a read-only grant.
func (u *Upstream) sessionForCall(ctx context.Context, name string) (*mcp.ClientSession, error) {
	readOnly := ctx.Value(readOnlyKey{}) == true
	check := ctx
	if readOnly {
		var cancel context.CancelFunc
		check, cancel = context.WithTimeout(ctx, toolsCheckTime)
		defer cancel()
	}
	sess, status, err := u.liveSession(check)
	if err != nil {
		if readOnly && ctx.Err() == nil && !errors.Is(err, ErrClosed) && !errors.Is(err, ErrOtherProvider) {
			return nil, ErrReadOnlyChanged
		}
		return nil, status.wrap(ctx, err)
	}
	if readOnly && !u.confirmReadOnly(check, sess, name) {
		return nil, ErrReadOnlyChanged
	}
	if window, ok := ctx.Value(scheduleKey{}).(store.Schedule); ok && !window.Active(time.Now()) {
		return nil, ErrScheduleClosed
	}
	return sess, nil
}

// Check the catalogue for this exact session, including any background refresh.
// Conflicting entries for the same name cannot establish a read-only hint.
func (u *Upstream) readOnly(sess *mcp.ClientSession, name string) bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.session != sess || time.Since(u.toolsAt) >= hintAge {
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
