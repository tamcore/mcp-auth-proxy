package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// WaitError means that a key gets no new request, or that its code is not
// checked, before Until.
type WaitError struct {
	Until time.Time
	// WrongCodes tells the wait after wrong codes from the shorter one after a
	// request that was denied or used up.
	WrongCodes bool
}

func (e *WaitError) Error() string {
	return "store: key must wait until " + FormatTime(e.Until)
}

// codeWait returns the wrong codes of a key since its last session, or a
// WaitError if its codes are not accepted at now.
func codeWait(ctx context.Context, q rowQuerier, keyID string, now time.Time) (failures int, err error) {
	var until any
	err = q.QueryRowContext(ctx, `SELECT code_failures, code_wait_until FROM keys WHERE id = ?`, keyID).
		Scan(&failures, &until)
	if isNoRows(err) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("store: read wrong codes: %w", err)
	}
	end, err := optionalTime(until)
	if err != nil {
		return 0, err
	}
	if end != nil && now.Before(*end) {
		return 0, &WaitError{Until: *end, WrongCodes: true}
	}
	return failures, nil
}

// CodeWait returns a WaitError if the codes of the key are not accepted at now.
func (s *Store) CodeWait(ctx context.Context, keyID string, now time.Time) error {
	_, err := codeWait(ctx, s.db, keyID, now)
	return err
}

// afterClosed returns a WaitError if the key's last request was denied or used
// up and was created less than floor ago.
func afterClosed(ctx context.Context, tx *sql.Tx, keyID string, now time.Time, floor time.Duration) error {
	var stored any
	err := tx.QueryRowContext(ctx, `SELECT request_closed_at FROM keys WHERE id = ?`, keyID).Scan(&stored)
	if isNoRows(err) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: read closed request: %w", err)
	}
	closed, err := optionalTime(stored)
	if err != nil {
		return err
	}
	if closed != nil && now.Before(closed.Add(floor)) {
		return &WaitError{Until: closed.Add(floor)}
	}
	return nil
}

// noteClosed keeps with the key when its denied or used up request was created.
func noteClosed(ctx context.Context, tx *sql.Tx, challengeID string) error {
	if _, err := tx.ExecContext(ctx, `
UPDATE keys SET request_closed_at = (SELECT created_at FROM challenges WHERE id = ?1)
WHERE id = (SELECT key_id FROM challenges WHERE id = ?1)`, challengeID); err != nil {
		return fmt.Errorf("store: note closed request: %w", err)
	}
	return nil
}

// useAttempt counts one attempt on a pending challenge and returns the new
// count, or ErrNotPending when no attempt is left.
func useAttempt(ctx context.Context, tx *sql.Tx, id string, maxAttempts int) (int, error) {
	var n int
	err := tx.QueryRowContext(ctx,
		`UPDATE challenges SET attempts = attempts + 1 WHERE id = ? AND status = ? AND attempts < ? RETURNING attempts`,
		id, ChallengePending, maxAttempts).Scan(&n)
	if isNoRows(err) {
		return 0, ErrNotPending
	}
	if err != nil {
		return 0, fmt.Errorf("store: use attempt: %w", err)
	}
	return n, nil
}

// ReserveAttempt counts one wrong attempt on a pending challenge before the
// client hears about it, so parallel guesses never exceed maxAttempts, and
// returns the new count. Without an attempt left it returns ErrNotPending. The
// attempt also counts for the key until GrantSession: wait returns how long the
// key must wait after that many. During this time the call returns a WaitError.
func (s *Store) ReserveAttempt(ctx context.Context, ch *Challenge, maxAttempts int, now time.Time,
	wait func(failures int) time.Duration) (int, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, fmt.Errorf("store: begin reserve attempt: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	failures, err := codeWait(ctx, tx, ch.KeyID, now)
	if err != nil {
		return 0, err
	}
	n, err := useAttempt(ctx, tx, ch.ID, maxAttempts)
	if err != nil {
		return 0, err
	}
	var until any
	if d := wait(failures + 1); d > 0 {
		until = FormatTime(now.Add(d))
	}
	if _, err := tx.ExecContext(ctx, `UPDATE keys SET code_failures = ?, code_wait_until = ? WHERE id = ?`,
		failures+1, until, ch.KeyID); err != nil {
		return 0, fmt.Errorf("store: count wrong codes: %w", err)
	}
	return n, tx.Commit()
}

// forgetWaits ends every wait of a key: it has a session.
func forgetWaits(ctx context.Context, tx *sql.Tx, keyID string) error {
	if _, err := tx.ExecContext(ctx, `
UPDATE keys SET code_failures = 0, code_wait_until = NULL, request_closed_at = NULL WHERE id = ?`, keyID); err != nil {
		return fmt.Errorf("store: forget waits: %w", err)
	}
	return nil
}
