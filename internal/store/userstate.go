package store

import (
	"context"
	"fmt"
)

// LinkedUpstreams returns the links of the user by the name of the upstream.
func (s *Store) LinkedUpstreams(ctx context.Context, userID string) (map[string]UpstreamLink, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT upstream, server, link_id FROM upstream_tokens WHERE user_id = ?`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list linked upstreams: %w", err)
	}
	defer func() { _ = rows.Close() }()
	linked := map[string]UpstreamLink{}
	for rows.Next() {
		var name string
		var link UpstreamLink
		if err := rows.Scan(&name, &link.Server, &link.ID); err != nil {
			return nil, fmt.Errorf("store: scan linked upstream: %w", err)
		}
		linked[name] = link
	}
	return linked, rows.Err()
}
