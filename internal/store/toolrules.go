package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
)

// NamespaceSep separates server and tool names in proxied tool names.
const NamespaceSep = toolselect.Sep

// ToolTarget is one tool of one exact server. Provider identifies the server
// (config.UpstreamConfig.Provider); Server is only its name.
type ToolTarget struct{ Provider, Server, Tool string }

// FullName is the name that clients call the tool by.
func (t ToolTarget) FullName() string { return t.Server + NamespaceSep + t.Tool }

// ToolPattern covers every tool of one exact server whose name matches, also
// tools that the server offers later. Pattern is the tool part of a selector.
type ToolPattern struct{ Provider, Server, Pattern string }

// FullName is the canonical selector.
func (p ToolPattern) FullName() string { return p.Server + NamespaceSep + p.Pattern }

// ToolRule lets keys of its owner call its tools without a one-time code:
// each selected key each selected tool and each tool that a pattern matches. AllKeys covers every current and
// future key of the owner; without it, an empty KeyIDs covers none.
type ToolRule struct {
	ID, UserID, Name string
	AllKeys          bool
	KeyIDs           []string
	Tools            []ToolTarget
	Patterns         []ToolPattern
	CreatedAt        time.Time
}

// MatchToolRule returns the ID of a rule that lets the key call the tool, or
// ErrNotFound. One rule must cover both. It reads the key's current state, so a
// revoked key, a disabled owner or a server taken from the key never matches.
func (s *Store) MatchToolRule(ctx context.Context, keyID string, t ToolTarget) (string, error) {
	return matchToolRule(ctx, s.db, keyID, t)
}

// ruleQuerier is the database or a transaction on it.
type ruleQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// matchToolRule reads what the rules of the key have for the server, exact tools
// first, and takes the first entry that covers the tool.
func matchToolRule(ctx context.Context, q ruleQuerier, keyID string, t ToolTarget) (string, error) {
	rows, err := q.QueryContext(ctx, `
SELECT r.id, e.tool, e.is_pattern FROM keys k
JOIN users u ON u.id = k.user_id AND u.disabled = 0
JOIN tool_rules r ON r.user_id = k.user_id
JOIN (
    SELECT rule_id, tool, 0 AS is_pattern FROM tool_rule_tools WHERE provider = ?1 AND server = ?2 AND tool = ?3
    UNION ALL
    SELECT rule_id, pattern, 1 FROM tool_rule_patterns WHERE provider = ?1 AND server = ?2
) e ON e.rule_id = r.id
WHERE k.id = ?4 AND k.revoked_at IS NULL
    AND EXISTS (SELECT 1 FROM json_each(k.upstreams) WHERE value = ?2)
    AND (r.all_keys = 1 OR EXISTS (SELECT 1 FROM tool_rule_keys c WHERE c.rule_id = r.id AND c.key_id = k.id))
ORDER BY e.is_pattern, r.rowid`, t.Provider, t.Server, t.Tool, keyID)
	if err != nil {
		return "", fmt.Errorf("store: match tool rule: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var id, tool string
		var isPattern bool
		if err := rows.Scan(&id, &tool, &isPattern); err != nil {
			return "", fmt.Errorf("store: scan tool rule: %w", err)
		}
		if !isPattern || toolselect.Match(tool, t.Tool) {
			return id, nil
		}
	}
	if err := rows.Err(); err != nil {
		return "", fmt.Errorf("store: match tool rule: %w", err)
	}
	return "", ErrNotFound
}

// ListToolRules returns the user's rules in the order of their creation.
func (s *Store) ListToolRules(ctx context.Context, userID string) ([]*ToolRule, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT r.id, r.user_id, r.name, r.all_keys, r.created_at,
    (SELECT json_group_array(key_id) FROM tool_rule_keys WHERE rule_id = r.id),
    (SELECT json_group_array(json_object('Provider', provider, 'Server', server, 'Tool', tool)
        ORDER BY server, provider, tool) FROM tool_rule_tools WHERE rule_id = r.id),
    (SELECT json_group_array(json_object('Provider', provider, 'Server', server, 'Pattern', pattern)
        ORDER BY server, provider, pattern) FROM tool_rule_patterns WHERE rule_id = r.id)
FROM tool_rules r WHERE r.user_id = ? ORDER BY r.rowid`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list tool rules: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*ToolRule
	for rows.Next() {
		var r ToolRule
		var created, keys, tools, patterns string
		if err := rows.Scan(&r.ID, &r.UserID, &r.Name, &r.AllKeys, &created, &keys, &tools, &patterns); err != nil {
			return nil, fmt.Errorf("store: scan tool rule: %w", err)
		}
		if r.CreatedAt, err = ParseTime(created); err != nil {
			return nil, fmt.Errorf("store: decode tool rule created_at: %w", err)
		}
		if err := errors.Join(json.Unmarshal([]byte(keys), &r.KeyIDs), json.Unmarshal([]byte(tools), &r.Tools),
			json.Unmarshal([]byte(patterns), &r.Patterns)); err != nil {
			return nil, fmt.Errorf("store: decode tool rule: %w", err)
		}
		out = append(out, &r)
	}
	return out, rows.Err()
}

// SaveToolRule creates the rule, or with isNew false replaces the owner's rule
// of the same ID. A foreign or unknown rule or key returns ErrNotFound.
func (s *Store) SaveToolRule(ctx context.Context, r *ToolRule, isNew bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin save tool rule: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if isNew {
		err = insertToolRule(ctx, tx, r)
	} else {
		err = replaceToolRule(ctx, tx, r)
	}
	if err != nil {
		return err
	}
	return tx.Commit()
}

func insertToolRule(ctx context.Context, tx *sql.Tx, r *ToolRule) error {
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO tool_rules (id, user_id, name, all_keys, created_at) VALUES (?, ?, ?, ?, ?)`,
		r.ID, r.UserID, r.Name, r.AllKeys, FormatTime(r.CreatedAt)); err != nil {
		return fmt.Errorf("store: create tool rule: %w", err)
	}
	return insertRuleParts(ctx, tx, r)
}

func replaceToolRule(ctx context.Context, tx *sql.Tx, r *ToolRule) error {
	if err := changeOne(ctx, tx, `UPDATE tool_rules SET name = ?, all_keys = ? WHERE id = ? AND user_id = ?`,
		r.Name, r.AllKeys, r.ID, r.UserID); err != nil {
		return err
	}
	for _, q := range []string{
		`DELETE FROM tool_rule_keys WHERE rule_id = ?`,
		`DELETE FROM tool_rule_tools WHERE rule_id = ?`,
		`DELETE FROM tool_rule_patterns WHERE rule_id = ?`,
	} {
		if _, err := tx.ExecContext(ctx, q, r.ID); err != nil {
			return fmt.Errorf("store: clear tool rule: %w", err)
		}
	}
	return insertRuleParts(ctx, tx, r)
}

func insertRuleParts(ctx context.Context, tx *sql.Tx, r *ToolRule) error {
	if !r.AllKeys {
		for _, id := range r.KeyIDs {
			if err := changeOne(ctx, tx, `INSERT INTO tool_rule_keys (rule_id, key_id)
SELECT ?, id FROM keys WHERE id = ? AND user_id = ?`, r.ID, id, r.UserID); err != nil {
				return err
			}
		}
	}
	for _, t := range r.Tools {
		if err := changeOne(ctx, tx, `INSERT INTO tool_rule_tools (rule_id, provider, server, tool) VALUES (?, ?, ?, ?)`,
			r.ID, t.Provider, t.Server, t.Tool); err != nil {
			return err
		}
	}
	for _, p := range r.Patterns {
		if err := changeOne(ctx, tx,
			`INSERT INTO tool_rule_patterns (rule_id, provider, server, pattern) VALUES (?, ?, ?, ?)`,
			r.ID, p.Provider, p.Server, p.Pattern); err != nil {
			return err
		}
	}
	return nil
}

// changeOne runs a statement on a tool rule; ErrNotFound means it changed nothing.
func changeOne(ctx context.Context, e execer, query string, args ...any) error {
	res, err := e.ExecContext(ctx, query, args...)
	if err != nil {
		return fmt.Errorf("store: change tool rule: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil || n == 0 {
		return cmp.Or(err, ErrNotFound)
	}
	return nil
}

// DeleteToolRule removes one of the user's rules.
func (s *Store) DeleteToolRule(ctx context.Context, userID, id string) error {
	return changeOne(ctx, s.db, `DELETE FROM tool_rules WHERE id = ? AND user_id = ?`, id, userID)
}

// AllowPendingTool is the owner's decision to always allow what a pending
// request asked for. In one transaction it closes the request, without a
// session, and makes sure that a rule covers its key and tool: an existing one,
// or draft, narrowed to exactly these two. It returns the ID of that rule.
// t must be the tool that the request was bound to. ErrNotPending means that
// the request was decided, replaced or has expired, ErrNotFound that the user
// cannot decide it or that the server changed; both change nothing.
func (s *Store) AllowPendingTool(ctx context.Context, challengeID string, t ToolTarget,
	draft ToolRule) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", fmt.Errorf("store: begin allow tool: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := resolveChallenge(ctx, tx, challengeID, ChallengeApproved); err != nil {
		return "", err
	}
	keyID, err := boundKey(ctx, tx, challengeID, t, draft.UserID, draft.CreatedAt)
	if err != nil {
		return "", err
	}
	id, err := matchToolRule(ctx, tx, keyID, t)
	if errors.Is(err, ErrNotFound) {
		draft.AllKeys, draft.KeyIDs, draft.Tools, draft.Patterns = false, []string{keyID}, []ToolTarget{t}, nil
		if err := insertToolRule(ctx, tx, &draft); err != nil {
			return "", err
		}
		id, err = matchToolRule(ctx, tx, keyID, t) // not for a revoked key or one without the server
	}
	if err != nil {
		return "", err
	}
	return id, tx.Commit()
}

// boundKey returns the key of a request of the user that was bound to t and has
// not expired at now.
func boundKey(ctx context.Context, tx *sql.Tx, challengeID string, t ToolTarget,
	userID string, now time.Time) (string, error) {
	var keyID, expires string
	err := tx.QueryRowContext(ctx, `
SELECT c.key_id, c.expires_at FROM challenges c JOIN keys k ON k.id = c.key_id
WHERE c.id = ? AND k.user_id = ? AND c.provider = ? AND c.provider <> '' AND c.tool_name = ?`,
		challengeID, userID, t.Provider, t.FullName()).Scan(&keyID, &expires)
	if isNoRows(err) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("store: read bound request: %w", err)
	}
	deadline, err := ParseTime(expires)
	if err != nil {
		return "", fmt.Errorf("store: decode challenge expires_at: %w", err)
	}
	if !now.Before(deadline) {
		return "", ErrNotPending
	}
	return keyID, nil
}
