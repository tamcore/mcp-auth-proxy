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
	owner, err := p.ownerOf(ctx, key)
	if err != nil {
		return err
	}
	return p.useFor(ctx, owner, name, fn)
}

func (p *Proxy) useFor(ctx context.Context, owner *store.User, name string, fn func(*upstream.Upstream) error) error {
	for attempt := 0; ; attempt++ {
		u, err := p.resolveFor(ctx, owner, name)
		if errors.Is(err, upstream.ErrUnknownUpstream) {
			return fmt.Errorf("%w: %w", errNotConfigured, err)
		}
		if err != nil {
			return err
		}
		err = fn(u)
		if attempt > 0 || !errors.Is(err, upstream.ErrClosed) {
			return err
		}
	}
}

// ownerOf loads the owner of a key; nil stands for a key without one.
func (p *Proxy) ownerOf(ctx context.Context, key *store.Key) (*store.User, error) {
	if key.UserID == nil {
		return nil, nil
	}
	owner, err := p.store.UserByID(ctx, *key.UserID)
	if err != nil {
		return nil, fmt.Errorf("mcpserver: load key owner: %w", err)
	}
	return owner, nil
}

// resolveFor finds a named upstream for the owner of a key: their own database
// upstreams win over same-named configured ones, a configured one must be
// available to them, and an OAuth one runs with their own token. A cache that
// ForgetUser dropped meanwhile is never used.
func (p *Proxy) resolveFor(ctx context.Context, owner *store.User, name string) (*upstream.Upstream, error) {
	if owner == nil {
		return p.pool.Get(name)
	}
	for {
		cache, gen, err := p.userCache(ctx, owner.ID)
		if err != nil {
			return nil, err
		}
		p.mu.Lock()
		if p.forgets[owner.ID] != gen {
			p.mu.Unlock()
			continue
		}
		u, err := p.resolveLocked(cache, owner, name)
		p.mu.Unlock()
		return u, err
	}
}

func (p *Proxy) resolveLocked(cache map[string]*upstream.Upstream, user *store.User,
	name string) (*upstream.Upstream, error) {
	if u, ok := cache[name]; ok {
		return u, nil
	}
	u, err := p.pool.GetFor(user.Username, name)
	if err != nil || !u.OAuth() {
		return u, err
	}
	owned := u.WithOwner(user.ID)
	cache[name] = owned
	return owned, nil
}

// ForgetUser drops the user's cached upstreams and per-key servers after
// they changed their own upstreams or OAuth links; the next request reads
// them anew. A call that still runs can finish on the old connection.
func (p *Proxy) ForgetUser(userID string) {
	p.mu.Lock()
	p.forgets[userID]++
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
	p.reportCacheLocked()
	p.mu.Unlock()
	for _, u := range dropped {
		end := u.BeginClose()
		go func() { _ = end() }() // Stop still waits for a process of it
	}
}

// Processes has every stdio server that this proxy started.
func (p *Proxy) Processes() *upstream.Processes { return p.pool.Processes() }

// Stop ends the stdio servers of all users, also those that ForgetUser dropped
// or that are still connecting. No new one starts after it.
func (p *Proxy) Stop() {
	ups := p.pool.All()
	p.mu.Lock()
	for _, cache := range p.userUps {
		for _, u := range cache {
			ups = append(ups, u)
		}
	}
	p.mu.Unlock()
	if err := p.Processes().Stop(ups); err != nil {
		p.logger.Error("stop stdio upstreams", "error", err)
	}
}

// userCache returns the user's upstream cache, seeded with their database
// upstreams on first use, and the user's ForgetUser generation it belongs to.
func (p *Proxy) userCache(ctx context.Context, userID string) (map[string]*upstream.Upstream, uint64, error) {
	for {
		p.mu.Lock()
		cache, ok := p.userUps[userID]
		gen := p.forgets[userID]
		p.mu.Unlock()
		if ok {
			return cache, gen, nil
		}
		ups, err := p.store.RunnableUserUpstreams(ctx, userID)
		if err != nil {
			return nil, 0, err
		}
		cache = map[string]*upstream.Upstream{}
		for _, row := range ups {
			cache[row.Name] = upstream.NewFromConfig(row.Config(), p.store, p.userClient, p.logger).Track(p.Processes())
		}
		p.mu.Lock()
		if p.forgets[userID] == gen {
			if existing, ok := p.userUps[userID]; ok {
				cache = existing
			} else {
				p.userUps[userID] = cache
			}
			p.mu.Unlock()
			return cache, gen, nil
		}
		// The rows may predate a ForgetUser; read them again.
		p.mu.Unlock()
	}
}
