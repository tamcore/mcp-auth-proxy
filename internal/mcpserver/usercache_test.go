package mcpserver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/egress"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

const (
	ownerID  = "u_own"
	mineName = "mine"
)

const ownUpstreamID = "us_1"

// seedOwnUpstream stores a user with one own upstream and returns a key on it.
func seedOwnUpstream(t *testing.T, p *Proxy) *store.Key {
	t.Helper()
	ctx := context.Background()
	now := time.Now().UTC()
	if err := p.store.CreateUser(ctx, &store.User{ID: ownerID, Username: "own", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	own := &store.UserUpstream{ID: ownUpstreamID, UserID: ownerID, Name: mineName,
		URL: echoUpstream(t).URL, CreatedAt: now}
	if err := p.store.CreateUserUpstream(ctx, own); err != nil {
		t.Fatal(err)
	}
	owner := ownerID
	return &store.Key{ID: "k_a", UserID: &owner, Upstreams: []string{mineName}}
}

func TestForgetUserDropsADeletedOwnUpstream(t *testing.T) {
	ctx := context.Background()
	p, _, _ := newTestProxy(t, echoUpstream(t).URL)
	key := seedOwnUpstream(t, p)
	if _, err := resolveKeyUpstream(ctx, p, key, mineName); err != nil {
		t.Fatal(err)
	}
	if err := p.store.DeleteUserUpstream(ctx, ownerID, ownUpstreamID); err != nil {
		t.Fatal(err)
	}
	p.ForgetUser(ownerID)
	if _, err := resolveKeyUpstream(ctx, p, key, mineName); err == nil {
		t.Fatal("a deleted own upstream is still proxied")
	}
}

func TestOwnUpstreamsDialThroughTheEgressGuard(t *testing.T) {
	ctx := context.Background()
	p, _, _ := newTestProxy(t, echoUpstream(t).URL)
	p.userClient = egress.New(egress.Allow{}).Client(0)
	now := time.Now().UTC()
	if err := p.store.CreateUser(ctx, &store.User{ID: ownerID, Username: "own", CreatedAt: now}); err != nil {
		t.Fatal(err)
	}
	own := &store.UserUpstream{ID: "us_1", UserID: ownerID, Name: mineName, URL: echoUpstream(t).URL, CreatedAt: now}
	if err := p.store.CreateUserUpstream(ctx, own); err != nil {
		t.Fatal(err)
	}
	owner := ownerID
	u, err := resolveKeyUpstream(ctx, p, &store.Key{ID: "k_a", UserID: &owner, Upstreams: []string{mineName}}, mineName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.Tools(ctx); err == nil || !strings.Contains(err.Error(), "egress") {
		t.Fatalf("own upstream on loopback must be refused by the guard, got %v", err)
	}
}

func TestUseUpstreamResolvesAgainAfterForgetUser(t *testing.T) {
	ctx := context.Background()
	p, _, _ := newTestProxy(t, echoUpstream(t).URL)
	key := seedOwnUpstream(t, p)
	var seen []*upstream.Upstream
	err := p.useUpstream(ctx, key, mineName, func(u *upstream.Upstream) error {
		seen = append(seen, u)
		if len(seen) == 1 {
			p.ForgetUser(ownerID)
		}
		_, err := u.Tools(ctx)
		return err
	})
	if err != nil || len(seen) != 2 || seen[0] == seen[1] {
		t.Fatalf("an evicted upstream must be resolved anew once: err=%v attempts=%d", err, len(seen))
	}
}

func TestServerBuiltAcrossForgetUserIsRebuilt(t *testing.T) {
	ctx := context.Background()
	p, _, _ := newTestProxy(t, echoUpstream(t).URL)
	key := seedOwnUpstream(t, p)
	cache, _, err := p.userCache(ctx, ownerID)
	if err != nil {
		t.Fatal(err)
	}
	forgetting := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		p.ForgetUser(ownerID)
		http.Error(w, "gone", http.StatusServiceUnavailable)
	}))
	t.Cleanup(forgetting.Close)
	p.mu.Lock()
	cache[mineName] = upstream.NewFromConfig(config.UpstreamConfig{Name: mineName, URL: forgetting.URL}, nil, nil, nil)
	p.mu.Unlock()
	if _, err := p.ServerFor(ctx, key); err != nil {
		t.Fatal(err)
	}
	p.mu.Lock()
	c, cached := p.servers[key.ID]
	p.mu.Unlock()
	if !cached || !c.retryAt.IsZero() || len(c.toolGens) != 1 {
		t.Fatalf("a build across ForgetUser must be redone from the fresh cache: cached=%v %+v", cached, c)
	}
}

func TestCachedServerTiedToUpstreamInstance(t *testing.T) {
	ctx := context.Background()
	p, _, _ := newTestProxy(t, echoUpstream(t).URL)
	key := seedOwnUpstream(t, p)
	u, err := resolveKeyUpstream(ctx, p, key, mineName)
	if err != nil {
		t.Fatal(err)
	}
	other := upstream.NewFromConfig(config.UpstreamConfig{Name: mineName, URL: "http://unused"}, nil, nil, nil)
	if !p.reusable(ctx, key, cachedServer{toolGens: map[string]toolGen{mineName: {up: u, gen: u.Generation()}}}) {
		t.Fatal("a server built from the current upstream must be reusable")
	}
	if p.reusable(ctx, key, cachedServer{toolGens: map[string]toolGen{mineName: {up: other, gen: u.Generation()}}}) {
		t.Fatal("a server built from a replaced upstream instance must be rebuilt, even with an equal generation")
	}
}
