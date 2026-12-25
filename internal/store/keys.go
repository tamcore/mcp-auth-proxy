package store

import (
	"cmp"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"time"
)

// Key kinds.
const (
	KeyKindStatic = "static"
	KeyKindOAuth  = "oauth"
)

// Key is one AI client's credential. SecretHash is sha256-hex of the token;
// the plaintext token is shown exactly once at creation and never stored.
type Key struct {
	ID         string
	Kind       string
	Label      string
	SecretHash string
	Upstreams  []string
	TTLSeconds int64
	CreatedAt  time.Time
	RevokedAt  *time.Time
	UserID     *string
	// LastUsedAt is the last authenticated request; LastSuccessAt the last
	// proxied tool call that returned without error.
	LastUsedAt    *time.Time
	LastSuccessAt *time.Time
	// AllowedCIDRs, when non-empty, are the only networks the key works from;
	// tool calls from TrustedCIDRs skip the one-time code.
	AllowedCIDRs []netip.Prefix
	TrustedCIDRs []netip.Prefix
	// CodeWaitUntil is set after too many wrong codes: no code is accepted before.
	CodeWaitUntil *time.Time
	// row is the key's database row; 0 for a key that was not loaded.
	row int64
}

const keyColumns = `rowid, id, kind, label, secret_hash, upstreams, ttl_seconds, created_at, revoked_at, user_id,
    last_used_at, last_success_at, allowed_cidrs, trusted_cidrs, code_wait_until`

// Revoked reports whether the key has been revoked.
func (k *Key) Revoked() bool { return k.RevokedAt != nil }

// Ref is a short name for the key on portal pages, to tell equal labels
// apart. It comes from the database row and the creation time, not from the
// ID: the ID of an older CLI key repeats the first bytes of its token.
func (k *Key) Ref() string {
	sum := sha256.Sum256(fmt.Appendf(nil, "key-ref\x00%d\x00%s", k.row, FormatTime(k.CreatedAt)))
	return hex.EncodeToString(sum[:4])
}

// CreateKey inserts a key. upstreams is stored as JSON.
func (s *Store) CreateKey(ctx context.Context, k *Key) error {
	return createKey(ctx, s.db, k)
}

// CreateKeyOnce inserts a key unless this method already created one with the
// same ID, even if that key was deleted since. It reports whether it did.
func (s *Store) CreateKeyOnce(ctx context.Context, k *Key) (bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("store: begin create key: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if isNew, err := useSubmission(ctx, tx, k.ID, k.CreatedAt); err != nil || !isNew {
		return false, err
	}
	if err := createKey(ctx, tx, k); err != nil {
		return false, err
	}
	return true, tx.Commit()
}

// useSubmission records a form submission; it reports false for a known ID.
func useSubmission(ctx context.Context, tx *sql.Tx, id string, at time.Time) (bool, error) {
	res, err := tx.ExecContext(ctx,
		`INSERT INTO form_submissions (id, created_at) VALUES (?, ?) ON CONFLICT DO NOTHING`, id, FormatTime(at))
	if err != nil {
		return false, fmt.Errorf("store: record form submission: %w", err)
	}
	rows, err := res.RowsAffected()
	return rows > 0, err
}

func createKey(ctx context.Context, e execer, k *Key) error {
	ups, err := json.Marshal(k.Upstreams)
	if err != nil {
		return fmt.Errorf("store: marshal upstreams: %w", err)
	}
	var revoked, userID any
	if k.RevokedAt != nil {
		revoked = FormatTime(*k.RevokedAt)
	}
	if k.UserID != nil {
		userID = *k.UserID
	}
	allowed, err := json.Marshal(nonNil(k.AllowedCIDRs))
	if err != nil {
		return fmt.Errorf("store: marshal allowed_cidrs: %w", err)
	}
	trusted, err := json.Marshal(nonNil(k.TrustedCIDRs))
	if err != nil {
		return fmt.Errorf("store: marshal trusted_cidrs: %w", err)
	}
	_, err = e.ExecContext(ctx, `
INSERT INTO keys (id, kind, label, secret_hash, upstreams, ttl_seconds, created_at, revoked_at, user_id,
    allowed_cidrs, trusted_cidrs)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		k.ID, k.Kind, k.Label, k.SecretHash, string(ups), k.TTLSeconds, FormatTime(k.CreatedAt), revoked, userID,
		string(allowed), string(trusted))
	if err != nil {
		return fmt.Errorf("store: create key: %w", err)
	}
	return nil
}

// KeyByHash resolves a key by its secret hash.
func (s *Store) KeyByHash(ctx context.Context, hash string) (*Key, error) {
	return s.keyWhere(ctx, `secret_hash = ?`, hash)
}

// KeyByID resolves a key by ID.
func (s *Store) KeyByID(ctx context.Context, id string) (*Key, error) {
	return s.keyWhere(ctx, `id = ?`, id)
}

func (s *Store) keyWhere(ctx context.Context, where string, arg string) (*Key, error) {
	return scanKeyRow(s.db.QueryRowContext(ctx, `SELECT `+keyColumns+` FROM keys WHERE `+where, arg))
}

// ListKeys returns all keys, revoked included, newest first.
func (s *Store) ListKeys(ctx context.Context) ([]*Key, error) {
	return s.listKeys(ctx, "")
}

// KeysOfUser is ListKeys for the keys of one user.
func (s *Store) KeysOfUser(ctx context.Context, userID string) ([]*Key, error) {
	return s.listKeys(ctx, `WHERE user_id = ?`, userID)
}

func (s *Store) listKeys(ctx context.Context, where string, args ...any) ([]*Key, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT `+keyColumns+` FROM keys `+where+` ORDER BY created_at DESC`, args...)
	if err != nil {
		return nil, fmt.Errorf("store: list keys: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*Key
	for rows.Next() {
		k, err := scanKeyRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

// RevokeKey sets revoked_at and kills the key's session and pending
// challenge in one transaction. It is idempotent.
func (s *Store) RevokeKey(ctx context.Context, id string, at time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(ctx, `UPDATE keys SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL`,
		FormatTime(at), id); err != nil {
		return fmt.Errorf("store: revoke key: %w", err)
	}
	if err := endSessions(ctx, tx, id, at); err != nil {
		return err
	}
	return tx.Commit()
}

// UpdateKeyUpstreams replaces the upstreams of a key the user owns.
func (s *Store) UpdateKeyUpstreams(ctx context.Context, id, userID string, upstreams []string) error {
	ups, err := json.Marshal(upstreams)
	if err != nil {
		return fmt.Errorf("store: marshal upstreams: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin update key upstreams: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	res, err := tx.ExecContext(ctx, `UPDATE keys SET upstreams = ? WHERE id = ? AND user_id = ?`,
		string(ups), id, userID)
	if err != nil {
		return fmt.Errorf("store: update key upstreams: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE key_id = ? AND all_servers = 0
    AND server NOT IN (SELECT value FROM json_each(?))`, id, string(ups)); err != nil {
		return fmt.Errorf("store: end sessions of removed servers: %w", err)
	}
	return tx.Commit()
}

// UpdateKeyTTL sets the session TTL of a key the user owns; 0 follows session_ttl.
func (s *Store) UpdateKeyTTL(ctx context.Context, id, userID string, ttlSeconds int64) error {
	res, err := s.db.ExecContext(ctx, `UPDATE keys SET ttl_seconds = ? WHERE id = ? AND user_id = ?`,
		ttlSeconds, id, userID)
	if err != nil {
		return fmt.Errorf("store: update key ttl: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

// UpdateKeyNetworks replaces the allowed and trusted networks of a key the user
// owns. If they are no longer those of key, it changes nothing and returns
// ErrChanged.
func (s *Store) UpdateKeyNetworks(ctx context.Context, key *Key, userID string, allowed, trusted []netip.Prefix) error {
	args := []any{}
	for _, list := range [][]netip.Prefix{allowed, trusted, key.AllowedCIDRs, key.TrustedCIDRs} {
		text, err := json.Marshal(nonNil(list))
		if err != nil {
			return fmt.Errorf("store: marshal networks: %w", err)
		}
		args = append(args, string(text))
	}
	res, err := s.db.ExecContext(ctx, `UPDATE keys SET allowed_cidrs = ?, trusted_cidrs = ?
WHERE allowed_cidrs = ? AND trusted_cidrs = ? AND id = ? AND user_id = ?`, append(args, key.ID, userID)...)
	if err != nil {
		return fmt.Errorf("store: update key networks: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: update key networks: %w", err)
	}
	if n > 0 {
		return nil
	}
	if now, err := s.KeyByID(ctx, key.ID); err != nil || now.UserID == nil || *now.UserID != userID {
		return cmp.Or(err, ErrNotFound)
	}
	return ErrChanged
}

func nonNil(p []netip.Prefix) []netip.Prefix {
	if p == nil {
		return []netip.Prefix{}
	}
	return p
}

// MarkKeyUsed records an authenticated request with the key.
func (s *Store) MarkKeyUsed(ctx context.Context, id string, at time.Time) error {
	return s.setKeyTime(ctx, "last_used_at", id, at)
}

// MarkKeySuccess records a successful proxied tool call with the key.
func (s *Store) MarkKeySuccess(ctx context.Context, id string, at time.Time) error {
	return s.setKeyTime(ctx, "last_success_at", id, at)
}

// setKeyTime sets one of the fixed activity columns.
func (s *Store) setKeyTime(ctx context.Context, column, id string, at time.Time) error {
	if _, err := s.db.ExecContext(ctx, `UPDATE keys SET `+column+` = ? WHERE id = ?`, FormatTime(at), id); err != nil {
		return fmt.Errorf("store: set key %s: %w", column, err)
	}
	return nil
}

func scanKeyRow(sc scanner) (*Key, error) {
	var k Key
	var ups, created, allowed, trusted string
	var revoked, userID, used, success, wait any
	cols := []any{&k.row, &k.ID, &k.Kind, &k.Label, &k.SecretHash, &ups, &k.TTLSeconds, &created, &revoked, &userID,
		&used, &success, &allowed, &trusted, &wait}
	if err := sc.Scan(cols...); err != nil {
		if isNoRows(err) {
			return nil, ErrNotFound
		}
		return nil, err
	}
	if err := json.Unmarshal([]byte(ups), &k.Upstreams); err != nil {
		return nil, fmt.Errorf("store: decode upstreams for key %s: %w", k.ID, err)
	}
	if err := json.Unmarshal([]byte(allowed), &k.AllowedCIDRs); err != nil {
		return nil, fmt.Errorf("store: decode allowed_cidrs for key %s: %w", k.ID, err)
	}
	if err := json.Unmarshal([]byte(trusted), &k.TrustedCIDRs); err != nil {
		return nil, fmt.Errorf("store: decode trusted_cidrs for key %s: %w", k.ID, err)
	}
	var err error
	if k.CreatedAt, err = ParseTime(created); err != nil {
		return nil, fmt.Errorf("store: decode created_at: %w", err)
	}
	for _, f := range []struct {
		raw any
		dst **time.Time
	}{{revoked, &k.RevokedAt}, {used, &k.LastUsedAt}, {success, &k.LastSuccessAt}, {wait, &k.CodeWaitUntil}} {
		if *f.dst, err = optionalTime(f.raw); err != nil {
			return nil, err
		}
	}
	if us, ok := userID.(string); ok && us != "" {
		k.UserID = &us
	}
	return &k, nil
}

// optionalTime decodes a nullable TEXT timestamp column.
func optionalTime(raw any) (*time.Time, error) {
	rs, ok := raw.(string)
	if !ok || rs == "" {
		return nil, nil
	}
	t, err := ParseTime(rs)
	if err != nil {
		return nil, fmt.Errorf("store: decode timestamp: %w", err)
	}
	return &t, nil
}

// DeleteRevokedKey removes a revoked key the user owns, with its sessions,
// challenges and access tokens. Audit entries stay. Active or foreign keys
// return ErrNotFound.
func (s *Store) DeleteRevokedKey(ctx context.Context, id, userID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	var n int
	err = tx.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM keys WHERE id = ? AND user_id = ? AND revoked_at IS NOT NULL`, id, userID).Scan(&n)
	if err != nil {
		return fmt.Errorf("store: check key: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	for _, q := range []string{
		`DELETE FROM sessions WHERE key_id = ?`,
		`DELETE FROM challenges WHERE key_id = ?`,
		`DELETE FROM access_tokens WHERE key_id = ?`,
		`DELETE FROM keys WHERE id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, id); err != nil {
			return fmt.Errorf("store: delete key: %w", err)
		}
	}
	return tx.Commit()
}
