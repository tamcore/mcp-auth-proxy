package mcpserver

import (
	"context"
	"errors"
	"fmt"

	"github.com/tamcore/mcp-auth-proxy/internal/store"
	"github.com/tamcore/mcp-auth-proxy/internal/upstream"
)

// errNotConfigured marks a key upstream that cannot be resolved.
var errNotConfigured = errors.New("mcpserver: upstream not configured")

// useUpstream runs fn on the key's named upstream. An upstream that
// ForgetUser closed meanwhile fails with ErrClosed before the tool call is
// sent, so it is resolved again once.
func (p *Proxy) useUpstream(ctx context.Context, key *store.Key, name string, fn func(*upstream.Upstream) error) error {
	for attempt := 0; ; attempt++ {
		u, err := p.resolveUpstream(ctx, key, name)
		if err != nil {
			return fmt.Errorf("%w: %w", errNotConfigured, err)
		}
		err = fn(u)
		if attempt > 0 || !errors.Is(err, upstream.ErrClosed) {
			return err
		}
	}
}

// resolveUpstream finds a named upstream for a key: the key owner's own
// database upstreams win over same-named global ones, and a global OAuth
// upstream runs with the key owner's own token.
func (p *Proxy) resolveUpstream(ctx context.Context, key *store.Key, name string) (*upstream.Upstream, error) {
	if key.UserID == nil {
		return p.pool.Get(name)
	}
	cache, err := p.userCache(ctx, *key.UserID)
	if err != nil {
		return nil, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if u, ok := cache[name]; ok {
		return u, nil
	}
	u, err := p.pool.Get(name)
	if err != nil || !u.OAuth() {
		return u, err
	}
	owned := u.WithOwner(*key.UserID)
	cache[name] = owned
	return owned, nil
}

// ForgetUser drops the user's cached upstreams and per-key servers after
// they changed their own upstreams; the next request reads them anew.
func (p *Proxy) ForgetUser(userID string) {
	p.mu.Lock()
	p.forgets++
	dropped := make([]*upstream.Upstream, 0, len(p.userUps[userID]))
	for _, u := range p.userUps[userID] {
		dropped = append(dropped, u)
	}
	delete(p.userUps, userID)
	for id, c := range p.servers {
		if c.userID == userID {
			delete(p.servers, id)
		}
	}
	p.mu.Unlock()
	for _, u := range dropped {
		_ = u.Close()
	}
}

// userCache returns the user's upstream cache, seeded with their database
// upstreams on first use.
func (p *Proxy) userCache(ctx context.Context, userID string) (map[string]*upstream.Upstream, error) {
	p.mu.Lock()
	cache, ok := p.userUps[userID]
	forgets := p.forgets
	p.mu.Unlock()
	if ok {
		return cache, nil
	}
	ups, err := p.store.RunnableUserUpstreams(ctx, userID)
	if err != nil {
		return nil, err
	}
	cache = map[string]*upstream.Upstream{}
	for _, row := range ups {
		cache[row.Name] = upstream.NewFromConfig(row.Config(), p.store, p.userClient, p.logger)
	}
	p.mu.Lock()
	existing, ok := p.userUps[userID]
	stale := p.forgets != forgets
	if !ok && !stale {
		p.userUps[userID] = cache
	}
	p.mu.Unlock()
	switch {
	case ok:
		return existing, nil
	case stale:
		// The rows may predate a ForgetUser; read them again.
		return p.userCache(ctx, userID)
	}
	return cache, nil
}
