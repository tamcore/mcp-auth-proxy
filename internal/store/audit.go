package store

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// AuditEntry is one recorded tool call.
type AuditEntry struct {
	ID        string
	UserID    string
	KeyID     string
	KeyLabel  string
	ToolName  string
	Arguments string
	Response  *string
	// Outcome is how the call ended, empty for entries from before it was
	// recorded.
	Outcome   string
	CreatedAt time.Time
}

// Audit outcomes.
const (
	AuditSuccess   = "success"
	AuditToolError = "tool_error" // the server answered with an error
	AuditFailed    = "failed"     // no answer from the server
)

// auditTime has a fixed width, so that the text sorts as time.
func auditTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000000Z") }

// AppendAudit records one proxied tool call. response may be nil.
func (s *Store) AppendAudit(ctx context.Context, e *AuditEntry) error {
	var resp any
	if e.Response != nil {
		resp = *e.Response
	}
	_, err := s.db.ExecContext(ctx, `
INSERT INTO audit_log (id, user_id, key_id, key_label, tool_name, arguments, response, outcome, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.ID, e.UserID, e.KeyID, e.KeyLabel, e.ToolName, e.Arguments, resp, e.Outcome, auditTime(e.CreatedAt))
	if err != nil {
		return fmt.Errorf("store: append audit: %w", err)
	}
	return nil
}

// AuditCursor is a position in a user's audit log, newest first.
type AuditCursor struct {
	At time.Time
	ID string
}

// Cursor is the position of e.
func (e *AuditEntry) Cursor() AuditCursor { return AuditCursor{At: e.CreatedAt, ID: e.ID} }

func (c AuditCursor) String() string { return auditTime(c.At) + "_" + c.ID }

// ParseAuditCursor reads the text form of a cursor.
func ParseAuditCursor(text string) (AuditCursor, error) {
	at, id, ok := strings.Cut(text, "_")
	t, err := ParseTime(at)
	if !ok || id == "" || err != nil {
		return AuditCursor{}, errors.New("store: invalid audit cursor")
	}
	return AuditCursor{At: t, ID: id}, nil
}

// AuditQuery selects a part of a user's audit log. Zero values do not limit,
// except Limit, which then is 100.
type AuditQuery struct {
	Since  time.Time    // no older entries
	Before *AuditCursor // only entries after this position
	Limit  int
}

// ListAuditForUser returns entries of one user, newest first.
func (s *Store) ListAuditForUser(ctx context.Context, userID string, q AuditQuery) ([]*AuditEntry, error) {
	if q.Limit <= 0 {
		q.Limit = 100
	}
	where, args := `user_id = ? AND created_at >= ?`, []any{userID, auditTime(q.Since)}
	if q.Before != nil {
		where += ` AND (created_at, id) < (?, ?)`
		args = append(args, auditTime(q.Before.At), q.Before.ID)
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, user_id, key_id, key_label, tool_name, arguments, response, outcome, created_at
FROM audit_log WHERE `+where+` ORDER BY created_at DESC, id DESC LIMIT ?`, append(args, q.Limit)...)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*AuditEntry
	for rows.Next() {
		var e AuditEntry
		var args, resp, created any
		if err := rows.Scan(&e.ID, &e.UserID, &e.KeyID, &e.KeyLabel, &e.ToolName, &args, &resp,
			&e.Outcome, &created); err != nil {
			return nil, err
		}
		if s2, ok := args.(string); ok {
			e.Arguments = s2
		}
		if s2, ok := resp.(string); ok {
			e.Response = &s2
		}
		t, perr := ParseTime(created.(string))
		if perr != nil {
			return nil, fmt.Errorf("store: decode audit created_at: %w", perr)
		}
		e.CreatedAt = t
		out = append(out, &e)
	}
	return out, rows.Err()
}

// auditPurgeBatch bounds one purge statement: the database has one connection,
// so calls wait while it runs.
const auditPurgeBatch = 1000

// DeleteAuditOlderThan removes the entries older than cutoff, in batches.
func (s *Store) DeleteAuditOlderThan(ctx context.Context, cutoff time.Time) (int64, error) {
	var total int64
	for {
		res, err := s.db.ExecContext(ctx, `DELETE FROM audit_log WHERE id IN (
    SELECT id FROM audit_log WHERE created_at < ? LIMIT ?)`, auditTime(cutoff), auditPurgeBatch)
		if err != nil {
			return total, fmt.Errorf("store: gc audit: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, fmt.Errorf("store: gc audit: %w", err)
		}
		if total += n; n < auditPurgeBatch {
			return total, nil
		}
	}
}
