package store

import (
	"context"
	"fmt"
	"time"
)

// SessionEnds returns the end of the live session of each key of the user that
// has one, by key ID.
func (s *Store) SessionEnds(ctx context.Context, userID string, now time.Time) (map[string]time.Time, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT s.key_id, s.expires_at FROM sessions s
JOIN keys k ON k.id = s.key_id WHERE k.user_id = ?`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list sessions: %w", err)
	}
	defer func() { _ = rows.Close() }()
	ends := map[string]time.Time{}
	for rows.Next() {
		var id, expires string
		if err := rows.Scan(&id, &expires); err != nil {
			return nil, fmt.Errorf("store: scan session: %w", err)
		}
		end, err := ParseTime(expires)
		if err != nil {
			return nil, fmt.Errorf("store: decode session expires_at: %w", err)
		}
		if now.Before(end) {
			ends[id] = end
		}
	}
	return ends, rows.Err()
}

// LinkedUpstreams returns the upstreams that the user has a token for, with the
// server of the token (UpstreamToken.Server).
func (s *Store) LinkedUpstreams(ctx context.Context, userID string) (map[string]string, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT upstream, server FROM upstream_tokens WHERE user_id = ?`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list linked upstreams: %w", err)
	}
	defer func() { _ = rows.Close() }()
	linked := map[string]string{}
	for rows.Next() {
		var name, server string
		if err := rows.Scan(&name, &server); err != nil {
			return nil, fmt.Errorf("store: scan linked upstream: %w", err)
		}
		linked[name] = server
	}
	return linked, rows.Err()
}
