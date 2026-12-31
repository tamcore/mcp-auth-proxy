package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/config"
)

// UserUpstream is an MCP server a single user configured in the database.
type UserUpstream struct {
	ID        string
	UserID    string
	Name      string
	URL       string
	Command   []string
	Headers   map[string]string
	CreatedAt time.Time
}

// Config converts the row to an upstream config (namespace name unchanged).
func (u *UserUpstream) Config() config.UpstreamConfig {
	return config.UpstreamConfig{
		OwnID:   u.ID,
		Name:    u.Name,
		URL:     u.URL,
		Command: u.Command,
		Headers: u.Headers,
	}
}

// Runnable reports whether the proxy may use the row: commands run only for
// admins.
func (u *UserUpstream) Runnable(admin bool) bool { return len(u.Command) == 0 || admin }

// CreateUserUpstream inserts a per-user upstream.
func (s *Store) CreateUserUpstream(ctx context.Context, u *UserUpstream) error {
	cmd, err := json.Marshal(u.Command)
	if err != nil {
		return fmt.Errorf("store: marshal command: %w", err)
	}
	hdr, err := json.Marshal(u.Headers)
	if err != nil {
		return fmt.Errorf("store: marshal headers: %w", err)
	}
	_, err = s.db.ExecContext(ctx, `
INSERT INTO user_upstreams (id, user_id, name, url, command, headers, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		u.ID, u.UserID, u.Name, u.URL, string(cmd), string(hdr), FormatTime(u.CreatedAt))
	if err != nil {
		return fmt.Errorf("store: create user upstream: %w", err)
	}
	return nil
}

// ListUserUpstreams returns all upstreams owned by a user.
func (s *Store) ListUserUpstreams(ctx context.Context, userID string) ([]*UserUpstream, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id, user_id, name, url, command, headers, created_at FROM user_upstreams WHERE user_id = ? ORDER BY name`,
		userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*UserUpstream
	for rows.Next() {
		u, err := scanUserUpstream(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// RunnableUserUpstreams returns the user's upstreams the proxy may start:
// stdio commands run only for admins, so a non-admin's command row (e.g.
// after a demotion) is never executed.
func (s *Store) RunnableUserUpstreams(ctx context.Context, userID string) ([]*UserUpstream, error) {
	user, err := s.UserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	all, err := s.ListUserUpstreams(ctx, userID)
	if err != nil {
		return nil, err
	}
	out := make([]*UserUpstream, 0, len(all))
	for _, u := range all {
		if u.Runnable(user.Admin) {
			out = append(out, u)
		}
	}
	return out, nil
}

// DeleteUserUpstream removes one owned upstream. It fails if the id does not
// belong to the user.
func (s *Store) DeleteUserUpstream(ctx context.Context, userID, id string) error {
	res, err := s.db.ExecContext(ctx, `DELETE FROM user_upstreams WHERE id = ? AND user_id = ?`, id, userID)
	if err != nil {
		return fmt.Errorf("store: delete user upstream: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotFound
	}
	return nil
}

func scanUserUpstream(sc scanner) (*UserUpstream, error) {
	var u UserUpstream
	var cmd, hdr, created string
	if err := sc.Scan(&u.ID, &u.UserID, &u.Name, &u.URL, &cmd, &hdr, &created); err != nil {
		return nil, err
	}
	var perr error
	if err := json.Unmarshal([]byte(cmd), &u.Command); err != nil {
		return nil, fmt.Errorf("store: decode command: %w", err)
	}
	if hdr != "" && hdr != "null" {
		if err := json.Unmarshal([]byte(hdr), &u.Headers); err != nil {
			return nil, fmt.Errorf("store: decode headers: %w", err)
		}
	}
	if u.CreatedAt, perr = ParseTime(created); perr != nil {
		return nil, fmt.Errorf("store: decode created_at: %w", perr)
	}
	return &u, nil
}

// A URL edit must target an owned HTTP server, never a command. An empty
// command slice is encoded as null or [] by CreateUserUpstream.
const ownedURL = `user_id = ? AND id = ? AND url <> '' AND command IN ('null', '[]')`

// UserUpstreamURL returns the name and address for an edit without credentials.
func (s *Store) UserUpstreamURL(ctx context.Context, userID, id string) (name, address string, err error) {
	err = scanOne(ctx, s, `SELECT name, url FROM user_upstreams WHERE `+ownedURL, []any{userID, id}, &name, &address)
	return name, address, err
}

// UserUpstreamAuthorization reads only the owner's saved Authorization header
// when they explicitly choose to preserve it during a URL edit.
func (s *Store) UserUpstreamAuthorization(ctx context.Context, userID, id string) (string, error) {
	const query = `SELECT coalesce(json_extract(headers, '$.Authorization'), '') FROM user_upstreams WHERE ` + ownedURL
	var header string
	err := scanOne(ctx, s, query, []any{userID, id}, &header)
	return header, err
}

// ReplaceUserUpstreamURL moves the owner's server and its saved grants together.
// Pending requests close in the same transaction. A new ID keeps in-flight
// calls and stale forms tied to the old endpoint.
func (s *Store) ReplaceUserUpstreamURL(ctx context.Context, oldID string, next *UserUpstream) error {
	if next.ID == "" || next.ID == oldID || next.URL == "" || len(next.Command) != 0 {
		return fmt.Errorf("store: expected a URL server with a fresh ID")
	}
	hdr, err := json.Marshal(next.Headers)
	if err != nil {
		return fmt.Errorf("store: marshal headers: %w", err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin URL change: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var name string
	err = tx.QueryRowContext(ctx, `UPDATE user_upstreams SET id = ?, url = ?, headers = ? WHERE `+ownedURL+
		` RETURNING name`, next.ID, next.URL, string(hdr), next.UserID, oldID).Scan(&name)
	if isNoRows(err) {
		return ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("store: replace user upstream URL: %w", err)
	}

	before, after := config.UpstreamConfig{OwnID: oldID}, next.Config()
	const ownerKeys = `SELECT id FROM keys WHERE user_id = ?1`
	oldScope := Scope{Provider: before.Provider(), Server: name}
	if err := retirePending(ctx, tx, ownerKeys, next.UserID, oldScope, nowUTC()); err != nil {
		return err
	}
	if err := invalidateMovedRules(ctx, tx, next.UserID, oldScope); err != nil {
		return fmt.Errorf("store: update rules for moved server: %w", err)
	}

	// Only change the provider. Keep session deadlines, key selections,
	// patterns and conditions exactly as the owner chose them.
	const ruleEntries = ` SET provider = ? WHERE provider = ? AND server = ?
    AND rule_id IN (SELECT id FROM tool_rules WHERE user_id = ?)`
	for _, q := range []string{
		`UPDATE sessions SET provider = ? WHERE provider = ? AND server = ?
    AND key_id IN (SELECT id FROM keys WHERE user_id = ?)`,
		`UPDATE tool_rule_tools` + ruleEntries,
		`UPDATE tool_rule_patterns` + ruleEntries,
		`UPDATE tool_rule_conditions` + ruleEntries,
	} {
		if _, err := tx.ExecContext(ctx, q, after.Provider(), before.Provider(), name, next.UserID); err != nil {
			return fmt.Errorf("store: move server permissions: %w", err)
		}
	}
	return tx.Commit()
}

// A URL edit moves child entries in place. Touch their rules so open rule
// editors and, via linked_rule_changed, schedule editors both become stale.
func invalidateMovedRules(ctx context.Context, tx *sql.Tx, userID string, scope Scope) error {
	_, err := tx.ExecContext(ctx, `
UPDATE tool_rules SET revision = revision + 1
WHERE user_id = ?1 AND id IN (
    SELECT rule_id FROM tool_rule_tools WHERE provider = ?2 AND server = ?3
    UNION ALL SELECT rule_id FROM tool_rule_patterns WHERE provider = ?2 AND server = ?3
    UNION ALL SELECT rule_id FROM tool_rule_conditions WHERE provider = ?2 AND server = ?3
)`, userID, scope.Provider, scope.Server)
	return err
}
