// Package mcpserver builds the per-key MCP server that fronts the upstreams:
// every upstream tool is exposed namespaced as {upstream}__{tool}, tools/list is
// ungated, and every tools/call except the `auth` tool is gated by the gate.
package mcpserver

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/metrics"
	"github.com/tamcore/mcp-auth-proxy/internal/scrub"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// NamespaceSep separates upstream and tool names in proxied tool names.
const NamespaceSep = store.NamespaceSep

// AuthToolName is the ungated authorization tool.
const AuthToolName = "auth"

// Proxy builds and caches one MCP server per key.
type Proxy struct {
	pool    *upstream.Pool
	store   *store.Store
	gate    *gate.Gate
	metrics *metrics.Metrics
	logger  *slog.Logger

	auditEnabled bool
	logResponses bool
	userClient   *http.Client

	mu      sync.Mutex
	servers map[string]cachedServer
	userUps map[string]map[string]*upstream.Upstream
	// forgets counts ForgetUser calls per user, so a cache read or server
	// build that raced one is not used or published.
	forgets map[string]uint64

	recordTimeout time.Duration
	buildTimeout  time.Duration
	list          func(ctx context.Context, owner *store.User, name string) discovered // listTools
	callTimeout   time.Duration
}

// recordTimeout bounds the database writes after a call. The store has one
// connection, and waiting for it has no limit of its own.
const recordTimeout = 2 * time.Second

// Options configures the proxy.
type Options struct {
	Pool         *upstream.Pool
	Store        *store.Store
	Gate         *gate.Gate
	Metrics      *metrics.Metrics
	Logger       *slog.Logger
	AuditEnabled bool
	LogResponses bool
	// UserClient dials users' own upstreams; nil uses the default transport.
	UserClient *http.Client
}

// New builds the proxy.
func New(o Options) *Proxy {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	p := &Proxy{
		pool: o.Pool, store: o.Store, gate: o.Gate, metrics: o.Metrics, logger: o.Logger,
		auditEnabled: o.AuditEnabled, logResponses: o.LogResponses, userClient: o.UserClient,
		servers: map[string]cachedServer{}, userUps: map[string]map[string]*upstream.Upstream{},
		forgets: map[string]uint64{}, recordTimeout: recordTimeout, buildTimeout: buildTimeout,
		callTimeout: maxCallTime,
	}
	p.list = p.listTools
	if p.gate != nil {
		p.gate.SetProviders(p.ProviderOf)
	}
	return p
}

// audit records one proxied call for the portal audit log.
func (p *Proxy) audit(ctx context.Context, key *store.Key,
	toolName string, args json.RawMessage, res *mcp.CallToolResult, outcome string) {
	if !p.auditEnabled || key.UserID == nil {
		return
	}
	id := make([]byte, 8)
	if _, err := rand.Read(id); err != nil {
		return
	}
	e := &store.AuditEntry{
		ID:        "a_" + hex.EncodeToString(id),
		UserID:    *key.UserID,
		KeyID:     key.ID,
		KeyLabel:  key.Label,
		ToolName:  toolName,
		Arguments: string(args),
		Outcome:   outcome,
		CreatedAt: time.Now().UTC(),
	}
	if p.logResponses && res != nil {
		if b, err := json.Marshal(res.Content); err == nil {
			s := string(b)
			e.Response = &s
		}
	}
	attrs := []any{"user_id", e.UserID, "key_id", e.KeyID, "key", e.KeyLabel, "tool", e.ToolName,
		"arguments", e.Arguments, "is_error", outcome != store.AuditSuccess, "outcome", outcome}
	if e.Response != nil {
		attrs = append(attrs, "response", *e.Response)
	}
	p.logger.Info("tool call", attrs...)
	if err := p.store.AppendAudit(ctx, e); err != nil {
		p.logger.Error("append audit", "error", err)
	}
}

// callProxied sends the arguments of a call on as they are, if the gate lets it.
func (p *Proxy) callProxied(ctx context.Context, key *store.Key,
	upstreamName, toolName string, call toolselect.Call) (*mcp.CallToolResult, error) {
	who := metrics.WhoOf(ctx, p.store, key)
	target := store.ToolTarget{Server: upstreamName, Tool: toolName}
	for {
		pinned, rule, blocked := p.gateBlocked(ctx, key, who, target, call)
		if blocked != nil {
			return blocked, nil
		}
		send := ctx
		if rule.Schedule != nil {
			send = upstream.DuringSchedule(ctx, *rule.Schedule)
		}
		start := time.Now()
		res, err := p.callUpstream(send, key, upstreamName, toolName, pinned, call.Arguments)
		took := time.Since(start)
		if errors.Is(err, upstream.ErrScheduleClosed) {
			target.Provider = pinned // check again for another grant or ordinary approval
			continue
		}
		if call.ReadOnly && errors.Is(err, upstream.ErrReadOnlyChanged) {
			// Nothing was sent. Check the same provider once without the
			// stale hint so independent grants and normal approval still work.
			target.Provider, call.ReadOnly = pinned, false
			continue
		}
		if rule.ID != "" {
			p.logger.Info("gate skipped: tool whitelist", "key", key.ID, "tool", target.FullName(), "rule", rule.ID)
		}
		return p.finishCall(ctx, key, who, target, call.Arguments, res, err, took), nil
	}
}

func (p *Proxy) finishCall(ctx context.Context, key *store.Key, who metrics.Who, target store.ToolTarget,
	args json.RawMessage, res *mcp.CallToolResult, err error, took time.Duration) *mcp.CallToolResult {
	upstreamName, toolName, fullName := target.Server, target.Tool, target.FullName()
	// The records are written also when the client gave up on the call, but
	// never hold up its result for longer than recordTimeout.
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), p.recordTimeout)
	defer cancel()
	if errors.Is(err, errNotConfigured) {
		p.metrics.ToolCall(who, upstreamName, toolName, metrics.ToolUpstreamError, 0)
		p.audit(rctx, key, fullName, args, nil, store.AuditFailed)
		msg := fmt.Sprintf("Tool %q failed: upstream %q is not configured.", fullName, upstreamName)
		return errorResult(msg)
	}
	if err != nil {
		p.logger.Error("upstream call failed", "upstream", upstreamName, "tool", toolName,
			"error", scrub.Error(err))
		p.metrics.ToolCall(who, upstreamName, toolName, metrics.ToolUpstreamError, took)
		p.audit(rctx, key, fullName, args, nil, store.AuditFailed)
		msg := fmt.Sprintf("Tool %q failed on upstream %q: %s.", fullName, upstreamName, upstream.FailureReason(err))
		return errorResult(msg)
	}
	outcome, audited := metrics.ToolSuccess, store.AuditSuccess
	if res.IsError {
		outcome, audited = metrics.ToolError, store.AuditToolError
	}
	p.metrics.ToolCall(who, upstreamName, toolName, outcome, took)
	p.audit(rctx, key, fullName, args, res, audited)
	if !res.IsError {
		if err := p.store.MarkKeySuccess(rctx, key.ID, time.Now().UTC()); err != nil {
			p.logger.Warn("mark key success", "key", key.ID, "error", err)
		}
	}
	return res
}

// AuthInput is the auth tool's argument: one required otp string, 3..8 chars.
type AuthInput struct {
	OTP string `json:"otp"`
}

// AuthOutput is the auth tool's structured output.
type AuthOutput struct {
	Message string `json:"message"`
}

// authInputSchema is the published JSON Schema for the auth tool: otp is a
// required string with minLength 3 and maxLength 8.
var authInputSchema = map[string]any{
	"type": "object",
	"properties": map[string]any{
		"otp": map[string]any{
			"type":        "string",
			"minLength":   3,
			"maxLength":   8,
			"description": "The one-time code from the owner's phone notification or web portal",
		},
	},
	"required":             []string{"otp"},
	"additionalProperties": false,
}

func (p *Proxy) addAuthTool(srv *mcp.Server, key *store.Key) {
	srv.AddTool(&mcp.Tool{
		Name: AuthToolName,
		Description: "Authorize this session with the one-time code from the owner's phone notification or web portal. " +
			"After success, retry the tool call you were blocked on.",
		InputSchema: authInputSchema,
	}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		var in AuthInput
		if err := json.Unmarshal(req.Params.Arguments, &in); err != nil {
			return errorResult("Invalid arguments: `otp` (string, 3-8 chars) is required."), nil
		}
		if len(in.OTP) < 3 || len(in.OTP) > 8 {
			return errorResult("Invalid arguments: `otp` must be 3-8 characters."), nil
		}
		return p.callAuth(ctx, key, in.OTP)
	})
}

func (p *Proxy) callAuth(ctx context.Context, key *store.Key, otp string) (*mcp.CallToolResult, error) {
	granted, err := p.gate.Verify(ctx, key, otp)
	who := metrics.WhoOf(ctx, p.store, key)
	if err == nil {
		p.metrics.Auth(who, metrics.AuthGranted)
		return textResult(gate.AuthorizedMessage(granted)), nil
	}
	if wait, ok := errors.AsType[*store.WaitError](err); ok {
		p.logger.Warn("one-time code not checked: too many wrong codes", "key", key.ID, "until", wait.Until)
		p.metrics.Auth(who, metrics.AuthWaiting)
		return errorResult(gate.WaitMessage(wait)), nil
	}
	result := metrics.AuthError
	switch {
	case errors.Is(err, gate.ErrNoChallenge), errors.Is(err, gate.ErrNotPending):
		result = metrics.AuthNoChallenge
	case errors.Is(err, gate.ErrWrongCode):
		result = metrics.AuthWrongCode
	case errors.Is(err, gate.ErrExhausted):
		result = metrics.AuthExhausted
	case errors.Is(err, gate.ErrExpired), errors.Is(err, gate.ErrServerChanged):
		result = metrics.AuthExpired
	default:
		p.logger.Error("check one-time code", "key", key.ID, "error", err)
	}
	p.metrics.Auth(who, result)
	return errorResult(authFailureMessage(err)), nil
}

func authFailureMessage(err error) string {
	switch {
	case errors.Is(err, gate.ErrWrongCode):
		return "Wrong one-time code. Ask the owner for the current code (phone notification or web portal) " +
			"and call `auth` again."
	case errors.Is(err, gate.ErrExhausted):
		return "No attempts left for this code. Do not guess. " +
			"Retry the blocked tool call; it says when a new code is possible."
	case errors.Is(err, gate.ErrExpired):
		return "The one-time code expired. Retry the blocked tool call to receive a fresh code."
	case errors.Is(err, gate.ErrServerChanged):
		return "The server of this request changed, so the code authorizes nothing. " +
			"Retry the blocked tool call to receive a fresh code."
	case errors.Is(err, gate.ErrNoChallenge), errors.Is(err, gate.ErrNotPending):
		return "No pending authorization request. Retry the tool call you were blocked on to receive a code."
	default:
		return "The one-time code could not be checked because of a temporary error. Call `auth` again with the same code."
	}
}

func textResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}

func errorResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}
