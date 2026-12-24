package store

import (
	"cmp"
	"context"
	"database/sql"
	"fmt"
	"time"
)

// nextCutoff returns at, or the second after the user's stored session cutoff if
// at is not later. A login right after a change counts as issued at the cutoff,
// so only a later cutoff ends it. Logins carry whole seconds.
func nextCutoff(ctx context.Context, q rowQuerier, userID string, at time.Time) (time.Time, error) {
	var stored any
	err := q.QueryRowContext(ctx, `SELECT sessions_since FROM users WHERE id = ?`, userID).Scan(&stored)
	if isNoRows(err) {
		return time.Time{}, ErrNotFound
	}
	if err != nil {
		return time.Time{}, fmt.Errorf("store: read session cutoff: %w", err)
	}
	last, err := optionalTime(stored)
	if err != nil {
		return time.Time{}, err
	}
	if last == nil || at.After(*last) {
		return at, nil
	}
	return time.Unix(last.Unix()+1, 0).UTC(), nil
}

// withCutoff runs change in a transaction with the next session cutoff of the
// user, which change must store. It returns that cutoff.
func (s *Store) withCutoff(ctx context.Context, userID string, at time.Time,
	change func(tx *sql.Tx, cutoff string) error) (time.Time, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return time.Time{}, fmt.Errorf("store: begin session cutoff: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	cutoff, err := nextCutoff(ctx, tx, userID, at)
	if err != nil {
		return time.Time{}, err
	}
	if err := change(tx, FormatTime(cutoff)); err != nil {
		return time.Time{}, err
	}
	return cutoff, tx.Commit()
}

// SetSessionsSince logs out every web session of the user issued before t, and
// also those that were issued at the last cutoff.
func (s *Store) SetSessionsSince(ctx context.Context, userID string, t time.Time) error {
	_, err := s.withCutoff(ctx, userID, t, func(tx *sql.Tx, cutoff string) error {
		if _, err := tx.ExecContext(ctx, `UPDATE users SET sessions_since = ? WHERE id = ?`, cutoff, userID); err != nil {
			return fmt.Errorf("store: set sessions_since: %w", err)
		}
		return nil
	})
	return err
}

// SetUserPassword replaces the password hash of user and, in the same write, logs
// out every web session like SetSessionsSince. It returns the cutoff. If the
// stored hash is no longer the one in user, it changes nothing and returns
// ErrNotFound.
func (s *Store) SetUserPassword(ctx context.Context, user *User, hash string,
	sessionsSince time.Time) (time.Time, error) {
	return s.withCutoff(ctx, user.ID, sessionsSince, func(tx *sql.Tx, cutoff string) error {
		res, err := tx.ExecContext(ctx,
			`UPDATE users SET password_hash = ?, sessions_since = ? WHERE id = ? AND password_hash = ?`,
			hash, cutoff, user.ID, user.PasswordHash)
		if err != nil {
			return fmt.Errorf("store: set password: %w", err)
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return cmp.Or(err, ErrNotFound)
		}
		return nil
	})
}
