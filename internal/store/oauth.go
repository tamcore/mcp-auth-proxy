package store

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"time"
)

// OAuthClient is a config-registered client of the client-facing
// authorization server.
type OAuthClient struct {
	ClientID     string
	Name         string
	RedirectURIs []string
	Confidential bool
	CreatedAt    time.Time
}

// UpsertOAuthClient registers a client from config.
func (s *Store) UpsertOAuthClient(ctx context.Context, c *OAuthClient) error {
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return fmt.Errorf("store: marshal redirect uris: %w", err)
	}
	conf := 0
	if c.Confidential {
		conf = 1
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO oauth_clients (client_id, name, redirect_uris, confidential, created_at) VALUES (?, ?, ?, ?, ?)
ON CONFLICT (client_id) DO UPDATE SET name = excluded.name,
    redirect_uris = excluded.redirect_uris, confidential = excluded.confidential`,
		c.ClientID, c.Name, string(uris), conf, FormatTime(c.CreatedAt))
	if err != nil {
		return fmt.Errorf("store: upsert oauth client: %w", err)
	}
	return nil
}

// PruneOAuthClients deletes every client not in keep and the access tokens
// issued to it, and revokes the identity keys those tokens belong to, so a
// client removed from config stops working.
func (s *Store) PruneOAuthClients(ctx context.Context, keep []string, at time.Time) error {
	ids, err := json.Marshal(keep)
	if err != nil {
		return fmt.Errorf("store: marshal client ids: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: prune oauth clients: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	const staleKeys = `SELECT key_id FROM access_tokens WHERE client_id NOT IN (SELECT value FROM json_each(?1))`
	if err := retirePending(ctx, tx, staleKeys, string(ids), AllServers(), at); err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE keys SET revoked_at = ?2 WHERE kind = 'oauth' AND revoked_at IS NULL AND id IN (` + staleKeys + `)`,
		`DELETE FROM sessions WHERE key_id IN (` + staleKeys + `)`,
		`DELETE FROM access_tokens WHERE client_id NOT IN (SELECT value FROM json_each(?1))`,
		`DELETE FROM oauth_clients WHERE client_id NOT IN (SELECT value FROM json_each(?1))`,
	} {
		if _, err := tx.ExecContext(ctx, q, string(ids), FormatTime(at)); err != nil {
			return fmt.Errorf("store: prune oauth clients: %w", err)
		}
	}
	return tx.Commit()
}

// OAuthClientByID loads a registered client.
func (s *Store) OAuthClientByID(ctx context.Context, clientID string) (*OAuthClient, error) {
	var c OAuthClient
	var uris, created string
	var conf int
	err := scanOne(ctx, s,
		`SELECT client_id, name, redirect_uris, confidential, created_at FROM oauth_clients WHERE client_id = ?`,
		[]any{clientID}, &c.ClientID, &c.Name, &uris, &conf, &created)
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(uris), &c.RedirectURIs); err != nil {
		return nil, fmt.Errorf("store: decode redirect uris: %w", err)
	}
	c.Confidential = conf == 1
	if c.CreatedAt, err = ParseTime(created); err != nil {
		return nil, fmt.Errorf("store: decode client created_at: %w", err)
	}
	return &c, nil
}

// ListOAuthClients returns all registered clients.
func (s *Store) ListOAuthClients(ctx context.Context) ([]*OAuthClient, error) {
	rows, err := s.db.QueryContext(ctx,
		`SELECT client_id, name, redirect_uris, confidential, created_at FROM oauth_clients ORDER BY client_id`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*OAuthClient
	for rows.Next() {
		var c OAuthClient
		var uris, created string
		var conf int
		if err := rows.Scan(&c.ClientID, &c.Name, &uris, &conf, &created); err != nil {
			return nil, err
		}
		if err := json.Unmarshal([]byte(uris), &c.RedirectURIs); err != nil {
			return nil, err
		}
		c.Confidential = conf == 1
		if c.CreatedAt, err = ParseTime(created); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// AccessToken is a client-facing OAuth access token (map_*). Only the hash is
// stored.
type AccessToken struct {
	TokenHash string
	KeyID     string
	ClientID  string
	ExpiresAt time.Time
	CreatedAt time.Time
}

// CreateAccessToken stores a new access token hash.
func (s *Store) CreateAccessToken(ctx context.Context, t *AccessToken) error {
	_, err := s.db.ExecContext(ctx, `
INSERT INTO access_tokens (token_hash, key_id, client_id, expires_at, created_at)
VALUES (?, ?, ?, ?, ?)`,
		t.TokenHash, t.KeyID, t.ClientID, FormatTime(t.ExpiresAt), FormatTime(t.CreatedAt))
	if err != nil {
		return fmt.Errorf("store: create access token: %w", err)
	}
	return nil
}

// AccessTokenByHash resolves an unexpired access token by hash.
func (s *Store) AccessTokenByHash(ctx context.Context, hash string, now time.Time) (*AccessToken, error) {
	var t AccessToken
	var expires, created string
	err := scanOne(ctx, s,
		`SELECT token_hash, key_id, client_id, expires_at, created_at FROM access_tokens WHERE token_hash = ?`,
		[]any{hash}, &t.TokenHash, &t.KeyID, &t.ClientID, &expires, &created)
	if err != nil {
		return nil, err
	}
	var perr error
	if t.ExpiresAt, perr = ParseTime(expires); perr != nil {
		return nil, fmt.Errorf("store: decode token expires_at: %w", perr)
	}
	if t.CreatedAt, perr = ParseTime(created); perr != nil {
		return nil, fmt.Errorf("store: decode token created_at: %w", perr)
	}
	if !now.Before(t.ExpiresAt) {
		return nil, ErrNotFound
	}
	return &t, nil
}

// UpstreamToken is the stored token set of one user's upstream OAuth link.
// UserID "" is the unowned slot (CLI link, keys without a user).
type UpstreamToken struct {
	Upstream     string
	UserID       string
	LinkID       string // set by SaveUpstreamToken; a refresh keeps it
	Server       string // see config.UpstreamConfig.TokenServer; empty before BindUpstreamTokens
	AccessToken  string
	RefreshToken string
	ExpiresAt    *time.Time
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

// UpstreamLink is one link of a user's account at a server. Linking again, also
// the same account, makes a new ID.
type UpstreamLink struct{ Server, ID string }

// Link returns the link that the token set belongs to.
func (t *UpstreamToken) Link() UpstreamLink { return UpstreamLink{Server: t.Server, ID: t.LinkID} }

// GetUpstreamToken loads a user's stored token set for an upstream.
func (s *Store) GetUpstreamToken(ctx context.Context, upstream, userID string) (*UpstreamToken, error) {
	var t UpstreamToken
	var expires any
	var created, updated string
	err := scanOne(ctx, s,
		`SELECT upstream, user_id, link_id, server, access_token, refresh_token, expires_at, created_at, updated_at
FROM upstream_tokens WHERE upstream = ? AND user_id = ?`,
		[]any{upstream, userID},
		&t.Upstream, &t.UserID, &t.LinkID, &t.Server, &t.AccessToken, &t.RefreshToken, &expires, &created, &updated)
	if err != nil {
		return nil, err
	}
	var perr error
	if t.CreatedAt, perr = ParseTime(created); perr != nil {
		return nil, fmt.Errorf("store: decode upstream token created_at: %w", perr)
	}
	if t.UpdatedAt, perr = ParseTime(updated); perr != nil {
		return nil, fmt.Errorf("store: decode upstream token updated_at: %w", perr)
	}
	if es, ok := expires.(string); ok && es != "" {
		et, perr := ParseTime(es)
		if perr != nil {
			return nil, fmt.Errorf("store: decode upstream token expires_at: %w", perr)
		}
		t.ExpiresAt = &et
	}
	return &t, nil
}

func formatExpiry(at *time.Time) any {
	if at == nil {
		return nil
	}
	return FormatTime(*at)
}

// SaveUpstreamToken stores the token set of a new link in place of any other.
// A refresh of the same link uses ReplaceUpstreamToken.
func (s *Store) SaveUpstreamToken(ctx context.Context, t *UpstreamToken) error {
	expires := formatExpiry(t.ExpiresAt)
	now := FormatTime(nowUTC())
	_, err := s.db.ExecContext(ctx, `
INSERT INTO upstream_tokens
    (upstream, user_id, link_id, server, access_token, refresh_token, expires_at, created_at, updated_at)
VALUES (?, ?, lower(hex(randomblob(16))), ?, ?, ?, ?, ?, ?)
ON CONFLICT (upstream, user_id) DO UPDATE SET link_id = excluded.link_id,
    server = excluded.server, access_token = excluded.access_token,
    refresh_token = excluded.refresh_token,
    expires_at = excluded.expires_at, updated_at = excluded.updated_at`,
		t.Upstream, t.UserID, t.Server, t.AccessToken, t.RefreshToken, expires, now, now)
	if err != nil {
		return fmt.Errorf("store: save upstream token: %w", err)
	}
	return nil
}

// unknownServer marks a token whose server cannot be known any more. No
// upstream has this value, so the user must link the account again.
const unknownServer = "unknown"

// BindUpstreamTokens records the server of tokens that were stored before the
// database had this column. servers has the current one of each upstream. All
// others get unknownServer, so that a later start cannot bind them to whatever
// has their name then.
func (s *Store) BindUpstreamTokens(ctx context.Context, servers map[string]string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin bind upstream tokens: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	for upstream, server := range servers {
		if _, err := tx.ExecContext(ctx, `UPDATE upstream_tokens SET server = ? WHERE upstream = ? AND server = ''`,
			server, upstream); err != nil {
			return fmt.Errorf("store: bind upstream tokens: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `UPDATE upstream_tokens SET server = ? WHERE server = ''`,
		unknownServer); err != nil {
		return fmt.Errorf("store: bind upstream tokens: %w", err)
	}
	return tx.Commit()
}

// ReplaceUpstreamToken stores t in place of old, the token set that it was
// refreshed from. If the user unlinked the account or linked one in the
// meantime, it changes nothing and returns ErrNotFound. It compares all values,
// because two token sets can be stored within one tick of the clock.
func (s *Store) ReplaceUpstreamToken(ctx context.Context, old, t *UpstreamToken) error {
	expires := formatExpiry(t.ExpiresAt)
	res, err := s.db.ExecContext(ctx, `
UPDATE upstream_tokens SET server = ?, access_token = ?, refresh_token = ?, expires_at = ?, updated_at = ?
WHERE upstream = ? AND user_id = ? AND updated_at = ?
    AND server = ? AND access_token = ? AND refresh_token = ? AND expires_at IS ?`,
		t.Server, t.AccessToken, t.RefreshToken, expires, FormatTime(nowUTC()),
		old.Upstream, old.UserID, FormatTime(old.UpdatedAt),
		old.Server, old.AccessToken, old.RefreshToken, formatExpiry(old.ExpiresAt))
	if err != nil {
		return fmt.Errorf("store: replace upstream token: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return cmp.Or(err, ErrNotFound)
	}
	return nil
}

// DeleteUpstreamToken removes a user's token set for an upstream (unlink).
func (s *Store) DeleteUpstreamToken(ctx context.Context, upstream, userID string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM upstream_tokens WHERE upstream = ? AND user_id = ?`, upstream, userID)
	if err != nil {
		return fmt.Errorf("store: delete upstream token: %w", err)
	}
	return nil
}
