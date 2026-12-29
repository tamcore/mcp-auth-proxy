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

// gateBlocked returns the permitted provider and matching rule, or a blocked
// result. An empty provider means a trusted network or an all-server session.
func (p *Proxy) gateBlocked(ctx context.Context, key *store.Key, who metrics.Who,
	target store.ToolTarget, call toolselect.Call) (provider string, rule store.ToolGrant,
	blocked *mcp.CallToolResult) {
	if addr, ok := ctx.Value(trustedClientKey{}).(netip.Addr); ok {
		p.logger.Info("gate skipped: trusted network", "key", key.ID, "tool", target.FullName(), "client", addr.String())
		return "", store.ToolGrant{}, nil
	}
	if target.Provider == "" {
		target.Provider = p.providerOf(ctx, key, target.Server)
	}
	if all, ok := p.gate.Check(ctx, key.ID, target); all {
		return "", store.ToolGrant{}, nil
	} else if ok {
		return target.Provider, store.ToolGrant{}, nil
	}
	if match := p.matchingRule(ctx, key, target, call); match.ID != "" {
		return target.Provider, match, nil
	}
	if target.Provider == "" { // nothing says what an approval would be for
		p.metrics.ToolCall(who, target.Server, target.Tool, metrics.ToolBlocked, 0)
		return "", store.ToolGrant{}, errorResult(fmt.Sprintf(
			"Blocked: the server %q of tool %q is not available for this key now, "+
				"so nobody can approve the call. It may need a linked account. Retry the call later.",
			target.Server, target.FullName()))
	}
	msg, err := p.gate.Block(ctx, key, target)
	if errors.Is(err, gate.ErrAuthorized) {
		return target.Provider, store.ToolGrant{}, nil
	}
	p.metrics.ToolCall(who, target.Server, target.Tool, metrics.ToolBlocked, 0)
	if err != nil {
		p.logger.Error("gate block failed", "key", key.ID, "tool", target.FullName(), "error", err)
		return "", store.ToolGrant{}, errorResult("Blocked: authorization could not be started. Retry the call.")
	}
	return "", store.ToolGrant{}, errorResult(msg)
}

// ProviderOf identifies the server that the key's calls reach by this name, and
// the linked account there. It is empty if the key reaches none, or has no link.
func (p *Proxy) ProviderOf(ctx context.Context, key *store.Key, name string) (string, error) {
	owner, err := p.ownerOf(ctx, key)
	if err != nil {
		return "", err
	}
	u, err := p.resolveFor(ctx, owner, name)
	if errors.Is(err, upstream.ErrUnknownUpstream) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return u.Provider(ctx)
}

// providerOf is ProviderOf for a call. No session for one server and no rule
// covers a server that cannot be identified.
func (p *Proxy) providerOf(ctx context.Context, key *store.Key, name string) string {
	provider, err := p.ProviderOf(ctx, key, name)
	if err != nil {
		p.logger.Error("server not identified", "key", key.ID, "upstream", name, "error", err)
		return ""
	}
	return provider
}

// matchingRule returns a whitelist rule of the key's owner covering this
// call. It changes no session and no pending request. An error allows nothing.
func (p *Proxy) matchingRule(ctx context.Context, key *store.Key, t store.ToolTarget,
	call toolselect.Call) store.ToolGrant {
	if t.Provider == "" || key.UserID == nil {
		return store.ToolGrant{}
	}
	rule, err := p.store.MatchToolGrant(ctx, key.ID, t, &call)
	if errors.Is(err, store.ErrNotFound) {
		return store.ToolGrant{}
	}
	if err != nil {
		p.logger.Error("whitelist not used", "key", key.ID, "tool", t.FullName(), "error", err)
		return store.ToolGrant{}
	}
	return rule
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
