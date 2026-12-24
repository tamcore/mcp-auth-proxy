package store

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// Challenge statuses.
const (
	ChallengePending   = "pending"
	ChallengeApproved  = "approved"
	ChallengeDenied    = "denied"
	ChallengeExhausted = "exhausted"
	// ChallengeSuperseded: replaced by a newer request or by a change of the
	// key's authorization, so nobody decided it.
	ChallengeSuperseded = "superseded"
)

// Session origins.
const (
	OriginOTP     = "otp"
	OriginApprove = "approve"
)

// Session is a per-key authorization window.
type Session struct {
	KeyID     string
	CreatedAt time.Time
	ExpiresAt time.Time
	Origin    string
}

// GetSession returns the live session for a key, or ErrNotFound when there is
// none or it has expired (expired sessions read as not-found).
func (s *Store) GetSession(ctx context.Context, keyID string, now time.Time) (*Session, error) {
	return getSession(ctx, s.db, keyID, now)
}

// rowQuerier is the database or a transaction on it.
type rowQuerier interface {
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func getSession(ctx context.Context, q rowQuerier, keyID string, now time.Time) (*Session, error) {
	var sess Session
	var created, expires string
	err := q.QueryRowContext(ctx, `SELECT key_id, created_at, expires_at, origin FROM sessions WHERE key_id = ?`,
		keyID).Scan(&sess.KeyID, &created, &expires, &sess.Origin)
	if isNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var err2 error
	if sess.CreatedAt, err2 = ParseTime(created); err2 != nil {
		return nil, fmt.Errorf("store: decode session created_at: %w", err2)
	}
	if sess.ExpiresAt, err2 = ParseTime(expires); err2 != nil {
		return nil, fmt.Errorf("store: decode session expires_at: %w", err2)
	}
	if !now.Before(sess.ExpiresAt) {
		return nil, ErrNotFound
	}
	return &sess, nil
}

// GrantSession creates or replaces the session for a key and supersedes the
// key's pending challenge, in one transaction. A non-empty challengeID is the
// challenge of the same key that earned the session: it becomes approved, or the
// call returns ErrNotPending and grants nothing. A revoked or unknown key returns ErrNotFound.
func (s *Store) GrantSession(ctx context.Context, sess *Session, challengeID string) error {
	return s.grantSession(ctx, sess, func(tx *sql.Tx) error {
		if challengeID == "" {
			return nil
		}
		return approveChallenge(ctx, tx, challengeID, sess.KeyID)
	})
}

// GrantSessionByCode is GrantSession after a right code. It uses an attempt of
// the challenge in the same transaction: without one left it returns
// ErrNotPending, while the key must wait a WaitError, and after a failure the
// attempt is still there.
func (s *Store) GrantSessionByCode(ctx context.Context, sess *Session, challengeID string, maxAttempts int) error {
	return s.grantSession(ctx, sess, func(tx *sql.Tx) error {
		if _, err := codeWait(ctx, tx, sess.KeyID, sess.CreatedAt); err != nil {
			return err
		}
		if _, err := useAttempt(ctx, tx, challengeID, maxAttempts); err != nil {
			return err
		}
		return approveChallenge(ctx, tx, challengeID, sess.KeyID)
	})
}

func (s *Store) grantSession(ctx context.Context, sess *Session, claim func(*sql.Tx) error) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin grant session: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := claim(tx); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `
INSERT INTO sessions (key_id, created_at, expires_at, origin)
SELECT id, ?, ?, ? FROM keys WHERE id = ? AND revoked_at IS NULL
ON CONFLICT (key_id) DO UPDATE SET created_at = excluded.created_at,
    expires_at = excluded.expires_at, origin = excluded.origin`,
		FormatTime(sess.CreatedAt), FormatTime(sess.ExpiresAt), sess.Origin, sess.KeyID)
	if err != nil {
		return fmt.Errorf("store: grant session: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("store: grant session: %w", err)
	}
	if n == 0 {
		return ErrNotFound
	}
	if err := supersedePending(ctx, tx, sess.KeyID, sess.CreatedAt); err != nil {
		return err
	}
	if err := forgetWaits(ctx, tx, sess.KeyID); err != nil {
		return err
	}
	return tx.Commit()
}

func approveChallenge(ctx context.Context, tx *sql.Tx, id, keyID string) error {
	res, err := tx.ExecContext(ctx, `UPDATE challenges SET status = ? WHERE id = ? AND key_id = ? AND status = ?`,
		ChallengeApproved, id, keyID, ChallengePending)
	if err != nil {
		return fmt.Errorf("store: approve challenge: %w", err)
	}
	if rows, err := res.RowsAffected(); err != nil || rows == 0 {
		return cmp.Or(err, ErrNotPending)
	}
	return nil
}

// EndSession removes the key's session, if any, and supersedes its pending
// challenge in the same transaction.
func (s *Store) EndSession(ctx context.Context, keyID string, now time.Time) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin end session: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := endSession(ctx, tx, keyID, now); err != nil {
		return err
	}
	return tx.Commit()
}

func endSession(ctx context.Context, tx *sql.Tx, keyID string, now time.Time) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE key_id = ?`, keyID); err != nil {
		return fmt.Errorf("store: end session: %w", err)
	}
	return supersedePending(ctx, tx, keyID, now)
}

func supersedePending(ctx context.Context, tx *sql.Tx, keyID string, now time.Time) error {
	return retirePending(ctx, tx, `?1`, keyID, now)
}

// retirePending closes the pending challenges of the keys that the SQL list
// keys selects (?1 is arg): a live one is superseded, one at or past its
// deadline stays expired. Deadlines are compared in Go like in the gate: SQL
// time functions stop at milliseconds, and the stored text does not sort.
func retirePending(ctx context.Context, tx *sql.Tx, keys string, arg any, now time.Time) error {
	status, err := retiredStatuses(ctx, tx, keys, arg, now)
	if err != nil {
		return fmt.Errorf("store: read pending challenges: %w", err)
	}
	for id, st := range status {
		if err := resolveChallenge(ctx, tx, id, st); err != nil {
			return fmt.Errorf("store: supersede pending challenge: %w", err)
		}
	}
	return nil
}

func retiredStatuses(ctx context.Context, tx *sql.Tx, keys string, arg any,
	now time.Time) (map[string]string, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT id, expires_at FROM challenges WHERE status = 'pending' AND key_id IN (`+keys+`)`, arg)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	out := map[string]string{}
	for rows.Next() {
		var id, expires string
		if err := rows.Scan(&id, &expires); err != nil {
			return nil, err
		}
		deadline, err := ParseTime(expires)
		if err != nil {
			return nil, err
		}
		out[id] = ChallengeExhausted
		if now.Before(deadline) {
			out[id] = ChallengeSuperseded
		}
	}
	return out, rows.Err()
}

// Challenge is a pending one-time-code gate for one key. PendingOTP carries the
// plaintext code for the single ntfy push only; it is never persisted (db:"-").
type Challenge struct {
	ID         string
	KeyID      string
	OTPHash    string
	ToolName   string
	Status     string
	Attempts   int
	CreatedAt  time.Time
	ExpiresAt  time.Time
	Provider   string // the exact server of the blocked call, empty if unknown
	PendingOTP string `db:"-"`
}

// PendingChallenge returns the key's live pending challenge, or ErrNotFound.
func (s *Store) PendingChallenge(ctx context.Context, keyID string, now time.Time) (*Challenge, error) {
	ch, err := s.challengeWhere(ctx, `key_id = ? AND status = ?`, []any{keyID, ChallengePending})
	if err != nil {
		return nil, err
	}
	if !now.Before(ch.ExpiresAt) {
		return nil, ErrNotFound
	}
	return ch, nil
}

// PendingChallengeAny returns the key's pending challenge even if expired, so
// the gate can distinguish "expired" from "no challenge".
func (s *Store) PendingChallengeAny(ctx context.Context, keyID string) (*Challenge, error) {
	return s.challengeWhere(ctx, `key_id = ? AND status = ?`, []any{keyID, ChallengePending})
}

// ChallengeByID loads a challenge regardless of status.
func (s *Store) ChallengeByID(ctx context.Context, id string) (*Challenge, error) {
	return s.challengeWhere(ctx, `id = ?`, []any{id})
}

func (s *Store) challengeWhere(ctx context.Context, where string, args []any) (*Challenge, error) {
	return getChallenge(ctx, s.db, where, args)
}

func getChallenge(ctx context.Context, q rowQuerier, where string, args []any) (*Challenge, error) {
	var ch Challenge
	var created, expires string
	err := q.QueryRowContext(ctx, `SELECT id, key_id, otp_hash, tool_name, status, attempts, created_at, expires_at,
    provider FROM challenges WHERE `+where, args...).Scan(
		&ch.ID, &ch.KeyID, &ch.OTPHash, &ch.ToolName, &ch.Status, &ch.Attempts, &created, &expires, &ch.Provider)
	if isNoRows(err) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var perr error
	if ch.CreatedAt, perr = ParseTime(created); perr != nil {
		return nil, fmt.Errorf("store: decode challenge created_at: %w", perr)
	}
	if ch.ExpiresAt, perr = ParseTime(expires); perr != nil {
		return nil, fmt.Errorf("store: decode challenge expires_at: %w", perr)
	}
	return &ch, nil
}

// CreateChallenge inserts a challenge and supersedes the key's older pending
// one, so at most one challenge per key is pending. A key with a live session
// needs none: the call returns ErrSessionLive. A revoked or unknown key returns
// ErrNotFound.
func (s *Store) CreateChallenge(ctx context.Context, ch *Challenge) error {
	_, err := s.OpenChallenge(ctx, ch, 0)
	return err
}

// OpenChallenge is CreateChallenge, but keeps a pending challenge that is
// younger than recent and returns it. Otherwise it returns ch. Parallel calls
// for one key therefore get the same challenge. It returns a WaitError after
// wrong codes, or if a request younger than recent was denied or used up.
func (s *Store) OpenChallenge(ctx context.Context, ch *Challenge, recent time.Duration) (*Challenge, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, fmt.Errorf("store: begin create challenge: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	switch _, err := getSession(ctx, tx, ch.KeyID, ch.CreatedAt); {
	case err == nil:
		return nil, ErrSessionLive
	case !errors.Is(err, ErrNotFound):
		return nil, err
	}
	if _, err := codeWait(ctx, tx, ch.KeyID, ch.CreatedAt); err != nil {
		return nil, err
	}
	open, err := getChallenge(ctx, tx, `key_id = ? AND status = ?`, []any{ch.KeyID, ChallengePending})
	if err != nil && !errors.Is(err, ErrNotFound) {
		return nil, err
	}
	isRecent := err == nil && ch.CreatedAt.Before(open.ExpiresAt) && ch.CreatedAt.Sub(open.CreatedAt) < recent
	if recent > 0 && isRecent {
		return open, nil
	}
	if err := afterClosed(ctx, tx, ch.KeyID, ch.CreatedAt, recent); err != nil {
		return nil, err
	}
	if err := insertChallenge(ctx, tx, ch); err != nil {
		return nil, err
	}
	return ch, tx.Commit()
}

func insertChallenge(ctx context.Context, tx *sql.Tx, ch *Challenge) error {
	if err := supersedePending(ctx, tx, ch.KeyID, ch.CreatedAt); err != nil {
		return err
	}
	res, err := tx.ExecContext(ctx, `
INSERT INTO challenges (id, key_id, otp_hash, tool_name, status, attempts, created_at, expires_at, provider)
SELECT ?, id, ?, ?, ?, ?, ?, ?, ? FROM keys WHERE id = ? AND revoked_at IS NULL`,
		ch.ID, ch.OTPHash, ch.ToolName, ch.Status, ch.Attempts, FormatTime(ch.CreatedAt), FormatTime(ch.ExpiresAt),
		ch.Provider, ch.KeyID)
	if err != nil {
		return fmt.Errorf("store: create challenge: %w", err)
	}
	if rows, err := res.RowsAffected(); err != nil || rows == 0 {
		return cmp.Or(err, ErrNotFound)
	}
	return nil
}

// ResolveChallenge moves a pending challenge to status, or returns
// ErrNotPending if another request resolved it first.
func (s *Store) ResolveChallenge(ctx context.Context, id, status string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin resolve challenge: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := resolveChallenge(ctx, tx, id, status); err != nil {
		return err
	}
	if status == ChallengeDenied || status == ChallengeExhausted {
		if err := noteClosed(ctx, tx, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// execer is the database or a transaction on it.
type execer interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
}

func resolveChallenge(ctx context.Context, e execer, id, status string) error {
	res, err := e.ExecContext(ctx, `UPDATE challenges SET status = ? WHERE id = ? AND status = ?`,
		status, id, ChallengePending)
	if err != nil {
		return fmt.Errorf("store: resolve challenge: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return ErrNotPending
	}
	return nil
}
