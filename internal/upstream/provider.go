package upstream

import (
	"context"
	"errors"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
	"github.com/tamcore/mcp-auth-proxy/internal/store"
)

// ErrOtherProvider means that a call was pinned to a server and link that are
// not the current ones. Nothing was sent.
var ErrOtherProvider = errors.New("upstream: the server or the linked account changed")

// ProviderOf identifies the server that a user reaches and, with oauth, the
// link of the user there: a refreshed token is the same link, a new link is
// another one. It is empty without a link that fits the server.
func ProviderOf(c *config.UpstreamConfig, link store.UpstreamLink) string {
	if c.OAuth == nil {
		return c.Provider()
	}
	if link.ID == "" || !TokenFits(link.Server, c) {
		return ""
	}
	if c.Provider() == "" {
		return ""
	}
	return c.Provider() + ":" + link.ID
}

// Provider is ProviderOf with the current link of the owner.
func (u *Upstream) Provider(ctx context.Context) (string, error) {
	if !u.OAuth() {
		return u.cfg.Provider(), nil
	}
	tok, err := u.storedToken(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	return ProviderOf(&u.cfg, tok.Link()), nil
}

type pinKey struct{}

// Pin limits the requests of a call to one provider. The token of each request
// is checked, so a link that changes during the call never gets it.
func Pin(ctx context.Context, provider string) context.Context {
	return context.WithValue(ctx, pinKey{}, provider)
}

func (u *Upstream) checkPin(ctx context.Context, link store.UpstreamLink) error {
	pinned, ok := ctx.Value(pinKey{}).(string)
	if ok && ProviderOf(&u.cfg, link) != pinned {
		return ErrOtherProvider
	}
	return nil
}
