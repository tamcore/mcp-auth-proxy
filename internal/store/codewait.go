package store

import (
	"context"
	"database/sql"
	"errors"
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
func codeWait(ctx context.Context, tx *sql.Tx, keyID string, now time.Time) (failures int, err error) {
	var until any
	err = tx.QueryRowContext(ctx, `SELECT code_failures, code_wait_until FROM keys WHERE id = ?`, keyID).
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

// afterClosed returns a WaitError if the key's newest request was denied or
// used up and is younger than floor.
func afterClosed(ctx context.Context, tx *sql.Tx, keyID string, now time.Time, floor time.Duration) error {
	newest, err := getChallenge(ctx, tx, `key_id = ? ORDER BY rowid DESC LIMIT 1`, []any{keyID})
	if errors.Is(err, ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	isClosed := newest.Status == ChallengeDenied || newest.Status == ChallengeExhausted
	if until := newest.CreatedAt.Add(floor); isClosed && now.Before(until) {
		return &WaitError{Until: until}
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

func forgetWrongCodes(ctx context.Context, tx *sql.Tx, keyID string) error {
	if _, err := tx.ExecContext(ctx, `UPDATE keys SET code_failures = 0, code_wait_until = NULL WHERE id = ?`,
		keyID); err != nil {
		return fmt.Errorf("store: forget wrong codes: %w", err)
	}
	return nil
}
