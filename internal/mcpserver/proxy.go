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
	"strings"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/gate"
	"github.com/tamcore/mcp-auth-proxy/internal/metrics"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
	"github.com/tamcore/mcp-auth-proxy/internal/version"
)

// NamespaceSep separates upstream and tool names in proxied tool names.
const NamespaceSep = "__"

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
}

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
	return &Proxy{
		pool: o.Pool, store: o.Store, gate: o.Gate, metrics: o.Metrics, logger: o.Logger,
		auditEnabled: o.AuditEnabled, logResponses: o.LogResponses, userClient: o.UserClient,
		servers: map[string]cachedServer{}, userUps: map[string]map[string]*upstream.Upstream{},
		forgets: map[string]uint64{},
	}
}

// cachedServer is a built per-key server and the upstream list it was built
// for; a key whose upstreams changed since is rebuilt.
type cachedServer struct {
	srv       *mcp.Server
	upstreams string
	userID    string
	// retryAt is set for a build with a failed upstream; it is rebuilt after.
	retryAt time.Time
}

// rebuildAfter spaces out retries of a failed upstream, so it is not asked
// again on every request.
const rebuildAfter = 30 * time.Second

// ServerFor returns the cached per-key MCP server, building it on first use.
func (p *Proxy) ServerFor(ctx context.Context, key *store.Key) (*mcp.Server, error) {
	sig := strings.Join(key.Upstreams, "\x00")
	p.mu.Lock()
	c, ok := p.servers[key.ID]
	p.mu.Unlock()
	if ok && c.upstreams == sig && (c.retryAt.IsZero() || time.Now().Before(c.retryAt)) {
		return c.srv, nil
	}
	c = cachedServer{upstreams: sig}
	if key.UserID != nil {
		c.userID = *key.UserID
	}
	p.mu.Lock()
	gen := p.forgets[c.userID]
	p.mu.Unlock()
	srv, complete := p.build(ctx, key)
	c.srv = srv
	if !complete {
		c.retryAt = time.Now().Add(rebuildAfter)
	}
	p.mu.Lock()
	if p.forgets[c.userID] == gen {
		p.servers[key.ID] = c
	}
	p.mu.Unlock()
	return srv, nil
}

// build assembles the key's server. A failing upstream only drops its own
// tools; the result is then incomplete and rebuilt after rebuildAfter.
func (p *Proxy) build(ctx context.Context, key *store.Key) (*mcp.Server, bool) {
	srv := mcp.NewServer(version.Implementation(), nil)
	p.addAuthTool(srv, key)
	complete := true
	for _, name := range key.Upstreams {
		if err := p.addUpstreamTools(ctx, srv, key, name); err != nil {
			p.logger.Warn("upstream unavailable for key", "key", key.ID, "upstream", name, "error", err)
			complete = false
		}
	}
	return srv, complete
}

func (p *Proxy) addUpstreamTools(ctx context.Context, srv *mcp.Server, key *store.Key, name string) error {
	var tools []mcp.Tool
	err := p.useUpstream(ctx, key, name, func(u *upstream.Upstream) (err error) {
		tools, err = u.Tools(ctx)
		return err
	})
	if errors.Is(err, upstream.ErrNoToken) {
		return fmt.Errorf("mcpserver: upstream %s is not linked for this user; link it in the web portal: %w", name, err)
	}
	if err != nil {
		return fmt.Errorf("mcpserver: upstream %s: %w", name, err)
	}
	for _, t := range tools {
		tool := t
		srv.AddTool(&mcp.Tool{
			Name:        name + NamespaceSep + tool.Name,
			Description: tool.Description,
			InputSchema: tool.InputSchema,
		}, func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			return p.callProxied(ctx, key, name, tool.Name, req.Params.Arguments)
		})
	}
	return nil
}

// audit records one proxied call for the portal audit log.
func (p *Proxy) audit(ctx context.Context, key *store.Key,
	toolName string, args json.RawMessage, res *mcp.CallToolResult) {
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
		CreatedAt: time.Now().UTC(),
	}
	if p.logResponses && res != nil {
		if b, err := json.Marshal(res.Content); err == nil {
			s := string(b)
			e.Response = &s
		}
	}
	attrs := []any{"user_id", e.UserID, "key_id", e.KeyID, "key", e.KeyLabel, "tool", e.ToolName,
		"arguments", e.Arguments, "is_error", res != nil && res.IsError}
	if e.Response != nil {
		attrs = append(attrs, "response", *e.Response)
	}
	p.logger.Info("tool call", attrs...)
	if err := p.store.AppendAudit(ctx, e); err != nil {
		p.logger.Error("append audit", "error", err)
	}
}

func (p *Proxy) callProxied(ctx context.Context, key *store.Key,
	upstreamName, toolName string, args json.RawMessage) (*mcp.CallToolResult, error) {
	fullName := upstreamName + NamespaceSep + toolName
	who := metrics.WhoOf(ctx, p.store, key)
	if blocked := p.gateBlocked(ctx, key, who, upstreamName, toolName); blocked != nil {
		return blocked, nil
	}
	start := time.Now()
	var res *mcp.CallToolResult
	err := p.useUpstream(ctx, key, upstreamName, func(u *upstream.Upstream) (err error) {
		res, err = u.Call(ctx, toolName, args)
		return err
	})
	took := time.Since(start)
	if errors.Is(err, errNotConfigured) {
		p.metrics.ToolCall(who, upstreamName, toolName, metrics.ToolUpstreamError, 0)
		msg := fmt.Sprintf("Tool %q failed: upstream %q is not configured.", fullName, upstreamName)
		return errorResult(msg), nil
	}
	if err != nil {
		// Sanitized: name the upstream, tool, and a fixed reason, never headers, URLs, or payloads.
		p.logger.Error("upstream call failed", "upstream", upstreamName, "tool", toolName, "error", err)
		p.metrics.ToolCall(who, upstreamName, toolName, metrics.ToolUpstreamError, took)
		msg := fmt.Sprintf("Tool %q failed on upstream %q: %s.", fullName, upstreamName, upstream.FailureReason(err))
		return errorResult(msg), nil
	}
	outcome := metrics.ToolSuccess
	if res.IsError {
		outcome = metrics.ToolError
	}
	p.metrics.ToolCall(who, upstreamName, toolName, outcome, took)
	p.audit(ctx, key, fullName, args, res)
	if !res.IsError {
		if err := p.store.MarkKeySuccess(ctx, key.ID, time.Now().UTC()); err != nil {
			p.logger.Warn("mark key success", "key", key.ID, "error", err)
		}
	}
	return res, nil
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
	expiry, err := p.gate.Verify(ctx, key, otp)
	who := metrics.WhoOf(ctx, p.store, key)
	if err == nil {
		p.metrics.Auth(who, metrics.AuthGranted)
		return textResult(gate.AuthorizedMessage(expiry)), nil
	}
	result := metrics.AuthError
	switch {
	case errors.Is(err, gate.ErrNoChallenge), errors.Is(err, gate.ErrNotPending):
		result = metrics.AuthNoChallenge
	case errors.Is(err, gate.ErrWrongCode):
		result = metrics.AuthWrongCode
	case errors.Is(err, gate.ErrExhausted):
		result = metrics.AuthExhausted
	case errors.Is(err, gate.ErrExpired):
		result = metrics.AuthExpired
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
		return "No attempts left for this code. Retry the blocked tool call to receive a fresh code."
	case errors.Is(err, gate.ErrExpired):
		return "The one-time code expired. Retry the blocked tool call to receive a fresh code."
	default:
		return "No pending authorization request. Retry the tool call you were blocked on to receive a code."
	}
}

func textResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}

func errorResult(msg string) *mcp.CallToolResult {
	return &mcp.CallToolResult{IsError: true, Content: []mcp.Content{&mcp.TextContent{Text: msg}}}
}
