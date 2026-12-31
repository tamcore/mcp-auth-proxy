// Package upstream owns the pool of MCP clients to the configured upstream
// servers. Connections are lazy, tool listing happens at connect time, and calls
// are forwarded with the client's own arguments. Static headers and OAuth token
// injection (with refresh-and-persist) wrap HTTP upstreams.
package upstream

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// ErrUnknownUpstream is returned when a name is not configured.
var ErrUnknownUpstream = errors.New("upstream: unknown upstream")

// ErrClosed is returned by an Upstream after Close.
var ErrClosed = errors.New("upstream: closed")

// Upstream is one connected (or lazily connectable) MCP server.
type Upstream struct {
	cfg       config.UpstreamConfig
	store     *store.Store
	httpc     *http.Client
	logger    *slog.Logger
	owner     string
	processes *Processes
	mu        sync.Mutex
	client    *mcp.Client
	session   *mcp.ClientSession
	child     *child             // the process of a stdio session
	watched   *mcp.ClientSession // the session that watchChild checks
	tools     []mcp.Tool
	toolsAt   time.Time     // last successful discovery for this session
	checkedAt time.Time     // last attempt, including failures, for background checks
	checking  chan struct{} // one in-flight discovery for this session
	closed    bool
	// gen changes with every new or dropped session (see Generation).
	gen uint64
	// These override the package defaults when set (tests).
	pingTimeout, refreshTimeout, closeTime, toolsAge time.Duration
	// toolListBudget overrides maxToolListBytes when set (tests).
	toolListBudget int
	// dialing admits one connect at a time; waiters give up with their
	// context or when done closes (Close), which also cancels the dial.
	dialing    chan struct{}
	done       chan struct{}
	cancelDial context.CancelFunc
}

// Pool is the set of configured upstreams by name.
type Pool struct {
	ups       map[string]*Upstream
	order     []string
	processes *Processes
}

// NewPool builds the pool from config. No connections are opened yet.
func NewPool(cfgs []config.UpstreamConfig, st *store.Store, httpc *http.Client, logger *slog.Logger) *Pool {
	p := &Pool{ups: map[string]*Upstream{}, processes: NewProcesses()}
	for _, c := range cfgs {
		p.ups[c.Name] = NewFromConfig(c, st, httpc, logger).Track(p.processes)
		p.order = append(p.order, c.Name)
	}
	return p
}

// WithOwner returns a fresh, unconnected copy of u whose OAuth tokens belong
// to the given user.
func (u *Upstream) WithOwner(userID string) *Upstream {
	return &Upstream{cfg: u.cfg, store: u.store, httpc: u.httpc, logger: u.logger, owner: userID}
}

// OAuth reports whether the upstream authenticates with per-user OAuth tokens.
func (u *Upstream) OAuth() bool { return u.cfg.OAuth != nil }

// NewFromConfig builds a single Upstream from a config (also used for
// database-defined per-user upstreams).
func NewFromConfig(c config.UpstreamConfig, st *store.Store, httpc *http.Client, logger *slog.Logger) *Upstream {
	if logger == nil {
		logger = slog.Default()
	}
	return &Upstream{cfg: c, store: st, httpc: httpc, logger: logger}
}

// Processes has the stdio servers of the pool and of upstreams that Track it.
func (p *Pool) Processes() *Processes { return p.processes }

// All returns every configured upstream.
func (p *Pool) All() []*Upstream { return slices.Collect(maps.Values(p.ups)) }

// Names returns the upstream names in config order.
func (p *Pool) Names() []string { return p.order }

// Get returns the upstream by name.
func (p *Pool) Get(name string) (*Upstream, error) {
	u, ok := p.ups[name]
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrUnknownUpstream, name)
	}
	return u, nil
}

// GetFor returns the upstream by name if the user may use it. To others it is
// unknown.
func (p *Pool) GetFor(username, name string) (*Upstream, error) {
	u, err := p.Get(name)
	if err != nil {
		return nil, err
	}
	if !u.cfg.Allows(username) {
		return nil, fmt.Errorf("%w: %s", ErrUnknownUpstream, name)
	}
	return u, nil
}

// Config returns the config of a named upstream.
func (p *Pool) Config(name string) (config.UpstreamConfig, error) {
	u, err := p.Get(name)
	if err != nil {
		return config.UpstreamConfig{}, err
	}
	return u.cfg, nil
}

// Connect lazily connects and lists tools. It is idempotent.
func (u *Upstream) Connect(ctx context.Context) error {
	_, _, _, err := u.connect(ctx)
	return err
}

func (u *Upstream) transport() (mcp.Transport, *child, error) {
	if u.cfg.URL != "" {
		hc := u.httpClientWithAuth()
		// The proxy has no use for messages outside of its requests, and a server
		// that does not answer the request for them would block the connection.
		return &mcp.StreamableClientTransport{Endpoint: u.cfg.URL, HTTPClient: hc, DisableStandaloneSSE: true,
			MaxEventSize: maxResponseBytes, // 0 means no limit in go-sdk 1.8.0, not the documented default
		}, nil, nil
	}
	c, err := u.newChild()
	if err != nil {
		return nil, nil, err
	}
	return c, c, nil
}

// maxResponseBytes caps one upstream JSON-RPC response (a tools/list or a
// tools/call result), also one event of a streamed answer, so a hostile upstream cannot exhaust memory.
const maxResponseBytes = 16 << 20

func (u *Upstream) httpClientWithAuth() *http.Client {
	base := http.DefaultTransport
	if u.httpc != nil {
		if tr, ok := u.httpc.Transport.(*http.Transport); ok {
			base = tr
		}
	}
	rt := &authRoundTripper{base: base, up: u, header: http.Header{}}
	for k, v := range u.cfg.Headers {
		rt.header.Set(k, v)
	}
	// No client timeout: it would cut long streamed answers; the caller's request
	// context bounds each call.
	return &http.Client{Transport: rt, CheckRedirect: refuseRedirect}
}

// refuseRedirect stops every redirect: the auth transport would send the
// upstream's bearer token or static headers to the new location, and a 307/308
// would resend a tool call.
func refuseRedirect(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}
