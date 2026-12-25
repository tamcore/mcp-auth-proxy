package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/metrics"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

var errProviderChanged = fmt.Errorf("%w: the server or the linked account changed during the call", errNotConfigured)

type trustedClientKey struct{}

// WithTrustedClient marks a request from one of its key's trusted networks;
// its tool calls skip the one-time code.
func WithTrustedClient(ctx context.Context, addr netip.Addr) context.Context {
	return context.WithValue(ctx, trustedClientKey{}, addr)
}

// gateBlocked returns the blocked result when the call needs a one-time code.
// pinned, if set, is the only server that the call may go to, because a rule of
// the owner allowed it for this one.
func (p *Proxy) gateBlocked(ctx context.Context, key *store.Key, who metrics.Who,
	upstreamName, toolName string, call toolselect.Call) (pinned string, blocked *mcp.CallToolResult) {
	fullName := upstreamName + NamespaceSep + toolName
	if addr, ok := ctx.Value(trustedClientKey{}).(netip.Addr); ok {
		p.logger.Info("gate skipped: trusted network", "key", key.ID, "tool", fullName, "client", addr.String())
		return "", nil
	}
	if p.gate.Check(ctx, key.ID) {
		return "", nil
	}
	target := store.ToolTarget{Provider: p.providerOf(ctx, key, upstreamName), Server: upstreamName, Tool: toolName}
	if p.ruleAllows(ctx, key, target, call) {
		return target.Provider, nil
	}
	msg, err := p.gate.Block(ctx, key, fullName, target.Provider)
	if errors.Is(err, gate.ErrAuthorized) {
		return "", nil
	}
	p.metrics.ToolCall(who, upstreamName, toolName, metrics.ToolBlocked, 0)
	if err != nil {
		p.logger.Error("gate block failed", "key", key.ID, "tool", fullName, "error", err)
		return "", errorResult("Blocked: authorization could not be started. Retry the call.")
	}
	return "", errorResult(msg)
}

// providerOf identifies the server that the key's calls reach by this name, and
// the linked account there. It is empty for a key without an owner, without a
// link and when the server cannot be resolved: no rule covers that.
func (p *Proxy) providerOf(ctx context.Context, key *store.Key, name string) string {
	if key.UserID == nil {
		return ""
	}
	owner, err := p.ownerOf(ctx, key)
	if err != nil {
		p.logger.Error("whitelist not used", "key", key.ID, "upstream", name, "error", err)
		return ""
	}
	u, err := p.resolveFor(ctx, owner, name)
	if err != nil {
		p.logger.Warn("whitelist not used", "key", key.ID, "upstream", name, "error", err)
		return ""
	}
	provider, err := u.Provider(ctx)
	if err != nil {
		p.logger.Error("whitelist not used", "key", key.ID, "upstream", name, "error", err)
	}
	return provider
}

// ruleAllows reports whether a whitelist rule of the key's owner covers this
// call. It changes no session and no pending request. An error allows nothing.
func (p *Proxy) ruleAllows(ctx context.Context, key *store.Key, t store.ToolTarget, call toolselect.Call) bool {
	if t.Provider == "" {
		return false
	}
	rule, err := p.store.MatchToolRule(ctx, key.ID, t, &call)
	if errors.Is(err, store.ErrNotFound) {
		return false
	}
	if err != nil {
		p.logger.Error("whitelist not used", "key", key.ID, "tool", t.FullName(), "error", err)
		return false
	}
	p.logger.Info("gate skipped: tool whitelist", "key", key.ID, "tool", t.FullName(), "rule", rule)
	return true
}

// forward sends the call to the key's upstream, but not to another one than
// pinned if that is set.
func (p *Proxy) forward(ctx context.Context, key *store.Key, upstreamName, toolName, pinned string,
	args json.RawMessage) (res *mcp.CallToolResult, err error) {
	err = p.useUpstream(ctx, key, upstreamName, func(u *upstream.Upstream) (err error) {
		if pinned == "" {
			res, err = u.Call(ctx, toolName, args)
			return err
		}
		if now, err := u.Provider(ctx); err != nil || now != pinned {
			return errors.Join(errProviderChanged, err)
		}
		res, err = u.Call(upstream.Pin(ctx, pinned), toolName, args)
		if errors.Is(err, upstream.ErrOtherProvider) {
			return errProviderChanged
		}
		return err
	})
	return res, err
}
