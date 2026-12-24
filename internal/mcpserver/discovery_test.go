package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/metrics"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

func resolveKeyUpstream(ctx context.Context, p *Proxy, key *store.Key, name string) (*upstream.Upstream, error) {
	owner, err := p.ownerOf(ctx, key)
	if err != nil {
		return nil, err
	}
	return p.resolveFor(ctx, owner, name)
}

// slowUpstream answers each request after the delay.
func slowUpstream(tb testing.TB, delay time.Duration) string {
	tb.Helper()
	return gatedUpstream(tb, func(r *http.Request) {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
		}
	})
}

// gatedUpstream calls wait before each answer.
func gatedUpstream(tb testing.TB, wait func(*http.Request)) string {
	tb.Helper()
	srv := mcp.NewServer(&mcp.Implementation{Name: "slow", Version: "1"}, nil)
	mcp.AddTool(srv, &mcp.Tool{Name: "ping"},
		func(context.Context, *mcp.CallToolRequest, struct{}) (*mcp.CallToolResult, any, error) {
			return &mcp.CallToolResult{}, nil, nil
		})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return srv }, nil)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(r.Body) // only then does the server notice a client that left
		if err != nil {
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		wait(r)
		h.ServeHTTP(w, r)
	}))
	tb.Cleanup(ts.Close)
	return ts.URL
}

func closeAll(tb testing.TB, pool *upstream.Pool) {
	tb.Helper()
	for _, name := range pool.Names() {
		u, err := pool.Get(name)
		if err != nil {
			tb.Fatal(err)
		}
		_ = u.Close()
	}
}

// proxyFor returns a proxy with one server per address and a key that has all
// of them, one twice.
func proxyFor(t *testing.T, addresses ...string) (*Proxy, *store.Key) {
	t.Helper()
	cfgs := make([]config.UpstreamConfig, 0, len(addresses))
	key := &store.Key{ID: "k", Label: "k"}
	for i, address := range addresses {
		name := fmt.Sprintf("s%02d", i)
		cfgs = append(cfgs, config.UpstreamConfig{Name: name, URL: address})
		key.Upstreams = append(key.Upstreams, name)
	}
	key.Upstreams = append(key.Upstreams, key.Upstreams[0])
	pool := upstream.NewPool(cfgs, nil, nil, nil)
	t.Cleanup(func() { closeAll(t, pool) })
	return New(Options{Pool: pool}), key
}

// TestServersAreAskedTogether has servers that answer only after all of them
// were asked.
func TestServersAreAskedTogether(t *testing.T) {
	const servers = 3
	var asked sync.WaitGroup
	asked.Add(servers)
	all := make(chan struct{})
	go func() { asked.Wait(); close(all) }()
	addresses := make([]string, 0, servers)
	for range servers {
		var first sync.Once
		addresses = append(addresses, gatedUpstream(t, func(r *http.Request) {
			first.Do(asked.Done)
			select {
			case <-all:
			case <-r.Context().Done():
			}
		}))
	}
	p, key := proxyFor(t, addresses...)
	srv, err := p.ServerFor(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	res, err := connectClient(t, srv).ListTools(t.Context(), nil)
	if err != nil || len(res.Tools) != servers+1 {
		t.Fatalf("%d tools, want one per server and auth, %v", len(res.Tools), err)
	}
}

func TestDiscoveryIsBoundedAndKeepsTheOrder(t *testing.T) {
	var mu sync.Mutex
	running, most := 0, 0
	address := gatedUpstream(t, func(*http.Request) {
		mu.Lock()
		running++
		most = max(most, running)
		mu.Unlock()
		time.Sleep(5 * time.Millisecond)
		mu.Lock()
		running--
		mu.Unlock()
	})
	p, key := proxyFor(t, slices.Repeat([]string{address}, 3*maxParallelLists)...)
	names := uniqueNames(key.Upstreams)
	for i, d := range p.discover(t.Context(), key, names) {
		if d.err != nil || d.gen.up != mustGet(t, p, names[i]) {
			t.Errorf("answer %d is not from %s: %v", i, names[i], d.err)
		}
	}
	// A server can have a standalone stream open beside its request.
	if most < 2 || most > 2*maxParallelLists {
		t.Errorf("%d requests at once, want 2 to %d", most, 2*maxParallelLists)
	}
}

// TestLimitIncludesCancelledRequests has servers that stall and whose
// cancellation takes 5 more seconds, as in the SDK.
func TestLimitIncludesCancelledRequests(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const healthy, stalled, cleanup = 4, 2 * maxParallelLists, 5 * time.Second
		p := New(Options{})
		var active, most atomic.Int32
		p.list = func(ctx context.Context, _ *store.User, name string) discovered {
			most.Store(max(most.Load(), active.Add(1)))
			defer active.Add(-1)
			if strings.HasPrefix(name, "healthy") {
				return discovered{tools: []mcp.Tool{{Name: name, InputSchema: json.RawMessage(`{"type":"object"}`)}}}
			}
			<-ctx.Done()
			time.Sleep(cleanup)
			return discovered{err: ctx.Err()}
		}
		key := &store.Key{ID: "k"}
		for i := range healthy {
			key.Upstreams = append(key.Upstreams, fmt.Sprintf("healthy%d", i))
		}
		for i := range stalled {
			key.Upstreams = append(key.Upstreams, fmt.Sprintf("stalled%d", i))
		}
		start := time.Now()
		srv, err := p.ServerFor(t.Context(), key)
		if took := time.Since(start); err != nil || took > buildTimeout {
			t.Errorf("the build took %v, %v", took, err)
		}
		if gens := p.servers[key.ID].toolGens; srv == nil || len(gens) != healthy {
			t.Errorf("%d servers answered, want the %d healthy ones", len(gens), healthy)
		}
		if most.Load() != maxParallelLists {
			t.Errorf("%d requests were active at once, want %d", most.Load(), maxParallelLists)
		}
		time.Sleep(buildTimeout) // the cancelled requests end
		if active.Load() != 0 {
			t.Errorf("%d requests are still active", active.Load())
		}
	})
}

func mustGet(t *testing.T, p *Proxy, name string) *upstream.Upstream {
	t.Helper()
	u, err := p.pool.Get(name)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestCancelledBuildIsNotCached(t *testing.T) {
	asked := make(chan struct{}, 64)
	release := make(chan struct{})
	p, key := proxyFor(t, gatedUpstream(t, func(r *http.Request) {
		asked <- struct{}{}
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}), slowUpstream(t, 0))
	ctx, cancel := context.WithCancel(t.Context())
	go func() { <-asked; cancel() }()
	if _, err := p.ServerFor(ctx, key); err != nil {
		t.Fatal(err)
	}
	if len(p.servers) != 0 {
		t.Fatal("the build of a client that left is cached")
	}
	close(release)
	srv, err := p.ServerFor(t.Context(), key)
	if err != nil {
		t.Fatal(err)
	}
	res, err := connectClient(t, srv).ListTools(t.Context(), nil)
	if err != nil || len(res.Tools) != 3 {
		t.Fatalf("the next request gets %d tools, %v", len(res.Tools), err)
	}
}

func TestUnusedServersLeaveTheCache(t *testing.T) {
	p, key := proxyFor(t, slowUpstream(t, 0))
	m := metrics.New(nil, nil, nil)
	p.metrics = m
	wantCached := func(n int, ids ...string) {
		t.Helper()
		if got := slices.Sorted(maps.Keys(p.servers)); !slices.Equal(got, ids) {
			t.Errorf("cached servers: %v, want %v", got, ids)
		}
		rec := httptest.NewRecorder()
		m.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		if line := fmt.Sprintf("mcp_proxy_cached_key_servers %d\n", n); !strings.Contains(rec.Body.String(), line) {
			t.Errorf("the metrics do not have %q", line)
		}
	}
	use := func(id, user string) {
		t.Helper()
		k := *key
		k.ID = id
		if _, err := p.ServerFor(t.Context(), &k); err != nil {
			t.Fatal(err)
		}
		c := p.servers[id]
		c.userID = user
		p.servers[id] = c
	}
	for _, id := range []string{"idle", "used"} {
		use(id, "")
		c := p.servers[id]
		c.lastUsed = c.lastUsed.Add(-serverIdle - time.Minute)
		p.servers[id] = c
	}
	use("used", "")
	use("new", "u_1")
	wantCached(2, "new", "used")
	p.ForgetUser("u_1")
	wantCached(1, "used")
}

// BenchmarkDiscovery builds the server of a key with three servers, of which
// some are slow. A cold build connects to them first.
func BenchmarkDiscovery(b *testing.B) {
	for _, slow := range []int{1, 3} {
		cfgs := make([]config.UpstreamConfig, 3)
		key := &store.Key{ID: "k", Label: "k"}
		for i := range cfgs {
			delay := time.Duration(0)
			if i < slow {
				delay = 50 * time.Millisecond
			}
			cfgs[i] = config.UpstreamConfig{Name: fmt.Sprintf("s%d", i), URL: slowUpstream(b, delay)}
			key.Upstreams = append(key.Upstreams, cfgs[i].Name)
		}
		b.Run(fmt.Sprintf("slow=%d/cold", slow), func(b *testing.B) {
			for b.Loop() {
				pool := upstream.NewPool(cfgs, nil, nil, nil)
				buildAll(b, New(Options{Pool: pool}), key)
				b.StopTimer()
				closeAll(b, pool)
				b.StartTimer()
			}
		})
		b.Run(fmt.Sprintf("slow=%d/warm", slow), func(b *testing.B) {
			pool := upstream.NewPool(cfgs, nil, nil, nil)
			p := New(Options{Pool: pool})
			buildAll(b, p, key)
			for b.Loop() {
				buildAll(b, p, key)
			}
			b.StopTimer()
			closeAll(b, pool)
		})
	}
}

func buildAll(b *testing.B, p *Proxy, key *store.Key) {
	b.Helper()
	if _, err := p.ServerFor(b.Context(), key); err != nil {
		b.Fatal(err)
	}
	if n := len(p.servers[key.ID].toolGens); n != len(key.Upstreams) {
		b.Fatalf("%d of %d servers answered", n, len(key.Upstreams))
	}
}
