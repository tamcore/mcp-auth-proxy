package store

import (
	"context"
	"fmt"
	"time"
)

const (
	// formRecordTTL is how long a used form stays known after its key is gone.
	formRecordTTL = 30 * 24 * time.Hour
	// grantMargin covers the moments of a consent and of a code exchange in
	// which the key has neither a code nor a token yet.
	grantMargin = time.Hour
	// cleanupBatch bounds one delete statement: the database has one
	// connection, so calls wait while it runs.
	cleanupBatch = 1000
)

// secondText sorts before every stored time of that second and after all
// earlier ones, whatever their fraction digits.
func secondText(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05") }

// RemoveExpired removes what nobody can use any more: expired access tokens and
// invites, old form records, and authorization requests that ended before
// since. OAuth keys without a token or a possible authorization code, which
// lives for codeTTL, are revoked, and removed once they were not used since.
func (s *Store) RemoveExpired(ctx context.Context, now, since time.Time, codeTTL time.Duration) error {
	const expired = `expires_at < ?1`
	for _, d := range []struct {
		table, where string
		before       time.Time
	}{
		{"access_tokens", expired, now},
		{"invites", expired, now},
		{"form_submissions", `created_at < ?1 AND id NOT IN (SELECT id FROM keys)`, now.Add(-formRecordTTL)},
		{"challenges", expired, since},
	} {
		if _, err := s.deleteWhere(ctx, d.table, d.where, secondText(d.before)); err != nil {
			return err
		}
	}
	// Two steps: the sum of both can be too large for a duration.
	return s.removeUnusedOAuthKeys(ctx, now, since, now.Add(-codeTTL).Add(-grantMargin))
}

// deleteWhere removes the rows of a fixed table that match where (?1 is arg),
// in batches.
func (s *Store) deleteWhere(ctx context.Context, table, where, arg string) (int64, error) {
	var total int64
	for {
		res, err := s.db.ExecContext(ctx, `DELETE FROM `+table+` WHERE rowid IN (
    SELECT rowid FROM `+table+` WHERE `+where+` LIMIT ?2)`, arg, cleanupBatch)
		if err != nil {
			return total, fmt.Errorf("store: clean up %s: %w", table, err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, fmt.Errorf("store: clean up %s: %w", table, err)
		}
		if total += n; n < cleanupBatch {
			return total, nil
		}
	}
}

func (s *Store) removeUnusedOAuthKeys(ctx context.Context, now, since, grantedBefore time.Time) error {
	const (
		unused = `SELECT id FROM keys WHERE kind = 'oauth' AND revoked_at IS NULL AND created_at < ?1
    AND id NOT IN (SELECT key_id FROM access_tokens)`
		forgotten = `SELECT id FROM keys WHERE kind = 'oauth' AND revoked_at IS NOT NULL AND created_at < ?1
    AND COALESCE(last_used_at, '') < ?1 AND COALESCE(last_success_at, '') < ?1
    AND id NOT IN (SELECT key_id FROM access_tokens) AND id NOT IN (SELECT key_id FROM challenges)`
	)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin key cleanup: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := retirePending(ctx, tx, unused, secondText(grantedBefore), AllServers(), now); err != nil {
		return err
	}
	for _, q := range []struct {
		sql    string
		before time.Time
	}{
		{`DELETE FROM sessions WHERE key_id IN (` + unused + `)`, grantedBefore},
		{`UPDATE keys SET revoked_at = ?2 WHERE id IN (` + unused + `)`, grantedBefore},
		{`DELETE FROM sessions WHERE key_id IN (` + forgotten + `)`, since},
		{`DELETE FROM keys WHERE id IN (` + forgotten + `)`, since},
	} {
		if _, err := tx.ExecContext(ctx, q.sql, secondText(q.before), FormatTime(now)); err != nil {
			return fmt.Errorf("store: clean up oauth keys: %w", err)
		}
	}
	return tx.Commit()
}
