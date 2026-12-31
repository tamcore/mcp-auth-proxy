package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"
)

// HasOAuthClients reports whether the proxy can offer client-facing OAuth.
func (s *Store) HasOAuthClients(ctx context.Context) (bool, error) {
	var ok bool
	err := scanOne(ctx, s, "SELECT EXISTS(SELECT 1 FROM oauth_clients)", nil, &ok)
	return ok, err
}

// ErrClientExists also covers a repeated create form after deletion.
var ErrClientExists = errors.New("OAuth client ID or form already used")

// CreatePortalClient registers a public client only once per form.
func (s *Store) CreatePortalClient(ctx context.Context, c *OAuthClient, submission string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if fresh, err := useSubmission(ctx, tx, "oauth_"+submission, c.CreatedAt); err != nil || !fresh {
		return cmp.Or(err, ErrClientExists)
	}
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `
INSERT INTO oauth_clients (client_id, name, redirect_uris, confidential, created_at, portal_revision)
VALUES (?, ?, ?, 0, ?, lower(hex(randomblob(16)))) ON CONFLICT(client_id) DO NOTHING`,
		c.ClientID, c.Name, string(uris), FormatTime(c.CreatedAt))
	if err != nil {
		return fmt.Errorf("store: create portal client: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return cmp.Or(err, ErrClientExists)
	}
	return tx.Commit()
}

// EditPortalClient replaces only the portal registration the admin reviewed.
func (s *Store) EditPortalClient(ctx context.Context, c *OAuthClient) error {
	uris, err := json.Marshal(c.RedirectURIs)
	if err != nil {
		return err
	}
	return requireClient(s.db.ExecContext(ctx, `
UPDATE oauth_clients SET name = ?, redirect_uris = ?, portal_revision = lower(hex(randomblob(16)))
WHERE client_id = ? AND portal_revision <> '' AND portal_revision = ?`,
		c.Name, string(uris), c.ClientID, c.PortalRevision))
}

func requireClient(result sql.Result, err error) error {
	if err != nil {
		return err
	}
	if n, err := result.RowsAffected(); err != nil || n == 0 {
		return cmp.Or(err, ErrNotFound)
	}
	return nil
}

// DeletePortalClient retires the reviewed registration and all its grants atomically.
func (s *Store) DeletePortalClient(ctx context.Context, id, revision string, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := requireClient(tx.ExecContext(ctx, `
DELETE FROM oauth_clients WHERE client_id = ? AND portal_revision <> '' AND portal_revision = ?`,
		id, revision)); err != nil {
		return err
	}
	if err := retireClients(ctx, tx, "SELECT ?1", id, at); err != nil {
		return err
	}
	return tx.Commit()
}

// retireClients takes a query for the removed client IDs with one parameter.
func retireClients(ctx context.Context, tx *sql.Tx, removed, param string, at time.Time) error {
	keys := `SELECT key_id FROM access_tokens WHERE client_id IN (` + removed + `)
UNION SELECT id FROM keys WHERE oauth_client_id IN (` + removed + `)`
	if err := retirePending(ctx, tx, keys, param, AllServers(), at); err != nil {
		return err
	}
	for _, q := range []string{
		`UPDATE keys SET revoked_at = ?2 WHERE kind = 'oauth' AND revoked_at IS NULL AND id IN (` + keys + `)`,
		`DELETE FROM sessions WHERE key_id IN (` + keys + `)`,
		`DELETE FROM access_tokens WHERE client_id IN (` + removed + `)`,
	} {
		if _, err := tx.ExecContext(ctx, q, param, FormatTime(at)); err != nil {
			return fmt.Errorf("store: retire client grants: %w", err)
		}
	}
	return nil
}

// CreateOAuthKey associates the identity with the registration at consent time.
// A concurrent removal either prevents this grant or revokes the new key.
func (s *Store) CreateOAuthKey(ctx context.Context, k *Key, client *OAuthClient) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := createKey(ctx, tx, k); err != nil {
		return err
	}
	if err := requireClient(tx.ExecContext(ctx, `
UPDATE keys SET oauth_client_id = ?1 WHERE id = ?2 AND kind = 'oauth'
AND EXISTS (SELECT 1 FROM oauth_clients WHERE client_id = ?1 AND portal_revision = ?3)`,
		client.ClientID, k.ID, client.PortalRevision)); err != nil {
		return err
	}
	return tx.Commit()
}

// ExchangeOAuthCode inserts the access token only if the registration is
// unchanged and its identity key is still active, in the same statement.
func (s *Store) ExchangeOAuthCode(ctx context.Context, t *AccessToken, revision string) error {
	return requireClient(s.db.ExecContext(ctx, `
INSERT INTO access_tokens (token_hash, key_id, client_id, expires_at, created_at)
SELECT ?, k.id, c.client_id, ?, ? FROM keys k JOIN oauth_clients c ON k.oauth_client_id = c.client_id
WHERE k.id = ? AND k.revoked_at IS NULL AND c.client_id = ? AND c.portal_revision = ?`,
		t.TokenHash, FormatTime(t.ExpiresAt), FormatTime(t.CreatedAt), t.KeyID, t.ClientID, revision))
}
