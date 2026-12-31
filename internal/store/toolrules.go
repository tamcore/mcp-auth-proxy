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
// With Conditions (toolselect.Conditions as text) it covers only the calls for
// which they hold, and Pattern can also be the exact name of a tool.
type ToolPattern struct{ Provider, Server, Pattern, Conditions string }

// FullName is the canonical selector.
func (p ToolPattern) FullName() string { return p.Server + NamespaceSep + p.Pattern + p.Conditions }

// LogName is the selector without what the arguments are compared with.
func (p ToolPattern) LogName() string {
	name := p.Server + NamespaceSep + p.Pattern
	if p.Conditions == "" {
		return name
	}
	conditions, err := toolselect.ParseConditions(p.Conditions)
	if err != nil {
		return name + "(?)"
	}
	return name + "(" + conditions.Fields() + ")"
}

// ToolRule lets keys of its owner call its tools without a one-time code:
// each selected key each selected tool and each tool that a pattern matches.
// AllKeys covers every current and future key of the owner; without it, an empty
// KeyIDs covers none.
type ToolRule struct {
	ID, UserID, Name string
	AllKeys          bool
	KeyIDs           []string
	Tools            []ToolTarget
	Patterns         []ToolPattern
	CreatedAt        time.Time
	Revision         int64     // version read by the owner before editing or deleting
	Schedule         *Schedule // nil means no time restriction
	PreviousSchedule *Schedule // link reviewed before replacing a rule
}

// ListToolRules returns the user's rules in the order of their creation.
func (s *Store) ListToolRules(ctx context.Context, userID string) ([]*ToolRule, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT r.id, r.user_id, r.name, r.all_keys, r.created_at, r.revision,
    (SELECT json_group_array(key_id) FROM tool_rule_keys WHERE rule_id = r.id),
    (SELECT json_group_array(json_object('Provider', provider, 'Server', server, 'Tool', tool)
        ORDER BY server, provider, tool) FROM tool_rule_tools WHERE rule_id = r.id),
    (SELECT json_group_array(json_object('Provider', provider, 'Server', server, 'Pattern', pattern)
        ORDER BY server, provider, pattern) FROM tool_rule_patterns WHERE rule_id = r.id),
    (SELECT json_group_array(json_object('Provider', provider, 'Server', server, 'Pattern', pattern,
        'Conditions', conditions) ORDER BY server, provider, conditions, pattern)
        FROM tool_rule_conditions WHERE rule_id = r.id), `+scheduleJSON+`
FROM tool_rules r `+scheduleJoin+` WHERE r.user_id = ? ORDER BY r.rowid`, userID)
	if err != nil {
		return nil, fmt.Errorf("store: list tool rules: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var out []*ToolRule
	for rows.Next() {
		var r ToolRule
		var created, keys, tools, patterns, conditional, window string
		var withConditions []ToolPattern
		if err := rows.Scan(&r.ID, &r.UserID, &r.Name, &r.AllKeys, &created, &r.Revision, &keys, &tools,
			&patterns, &conditional, &window); err != nil {
			return nil, fmt.Errorf("store: scan tool rule: %w", err)
		}
		if r.CreatedAt, err = ParseTime(created); err != nil {
			return nil, fmt.Errorf("store: decode tool rule created_at: %w", err)
		}
		if err := errors.Join(json.Unmarshal([]byte(keys), &r.KeyIDs), json.Unmarshal([]byte(tools), &r.Tools),
			json.Unmarshal([]byte(patterns), &r.Patterns),
			json.Unmarshal([]byte(conditional), &withConditions), json.Unmarshal([]byte(window), &r.Schedule)); err != nil {
			return nil, fmt.Errorf("store: decode tool rule: %w", err)
		}
		r.Patterns = append(r.Patterns, withConditions...)
		r.PreviousSchedule = r.Schedule
		out = append(out, &r)
	}
	return out, rows.Err()
}

// SaveToolRule creates a rule or replaces the reviewed revision. A stale
// edit returns ErrChanged. A foreign or unknown rule or key returns ErrNotFound.
func (s *Store) SaveToolRule(ctx context.Context, r *ToolRule, isNew bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin save tool rule: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	if err := r.checkSchedules(ctx, tx); err != nil {
		return err
	}
	if isNew {
		err = insertToolRule(ctx, tx, r)
	} else {
		err = replaceToolRule(ctx, tx, r)
	}
	if err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	if isNew {
		r.Revision = 1
	} else {
		r.Revision++
	}
	return nil
}

func insertToolRule(ctx context.Context, tx *sql.Tx, r *ToolRule) error {
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO tool_rules (id, user_id, name, all_keys, created_at, schedule_id) VALUES (?, ?, ?, ?, ?, ?)`,
		r.ID, r.UserID, r.Name, r.AllKeys, FormatTime(r.CreatedAt), r.Schedule.link()); err != nil {
		return fmt.Errorf("store: create tool rule: %w", err)
	}
	return insertRuleParts(ctx, tx, r)
}

func replaceToolRule(ctx context.Context, tx *sql.Tx, r *ToolRule) error {
	if err := changeOne(ctx, tx, `UPDATE tool_rules SET name = ?, all_keys = ?, schedule_id = ?,
 revision = revision + 1 WHERE id = ? AND user_id = ? AND schedule_id IS ? AND revision = ?`,
		r.Name, r.AllKeys, r.Schedule.link(), r.ID, r.UserID, r.PreviousSchedule.link(), r.Revision); err != nil {
		return ruleWriteError(ctx, tx, r.UserID, r.ID, err)
	}
	for _, q := range []string{
		`DELETE FROM tool_rule_keys WHERE rule_id = ?`,
		`DELETE FROM tool_rule_tools WHERE rule_id = ?`,
		`DELETE FROM tool_rule_patterns WHERE rule_id = ?`,
		`DELETE FROM tool_rule_conditions WHERE rule_id = ?`,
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
		if err := insertPattern(ctx, tx, r.ID, p); err != nil {
			return err
		}
	}
	return nil
}

func insertPattern(ctx context.Context, tx *sql.Tx, ruleID string, p ToolPattern) error {
	if p.Conditions == "" {
		return changeOne(ctx, tx,
			`INSERT INTO tool_rule_patterns (rule_id, provider, server, pattern) VALUES (?, ?, ?, ?)`,
			ruleID, p.Provider, p.Server, p.Pattern)
	}
	return changeOne(ctx, tx,
		`INSERT INTO tool_rule_conditions (rule_id, provider, server, pattern, conditions) VALUES (?, ?, ?, ?, ?)`,
		ruleID, p.Provider, p.Server, p.Pattern, p.Conditions)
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

// DeleteToolRule checks both the rule and its linked schedule at the revisions the owner confirmed.
func (s *Store) DeleteToolRule(ctx context.Context, userID, id string, revision int64, schedule *Schedule) error {
	var scheduleRevision int64
	if schedule != nil {
		scheduleRevision = schedule.Revision
	}
	err := changeOne(ctx, s.db, `DELETE FROM tool_rules WHERE id = ? AND user_id = ? AND revision = ?
 AND schedule_id IS ? AND (schedule_id IS NULL OR EXISTS (
    SELECT 1 FROM tool_schedules WHERE id = tool_rules.schedule_id AND user_id = tool_rules.user_id AND revision = ?
 ))`, id, userID, revision, schedule.link(), scheduleRevision)
	return ruleWriteError(ctx, s.db, userID, id, err)
}

// The write itself checks the revision. Only distinguish a stale version
// from a missing rule for its owner.
func ruleWriteError(ctx context.Context, q rowQuerier, userID, id string, err error) error {
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	var exists bool
	if err := q.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tool_rules WHERE user_id=? AND id=?)`,
		userID, id).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return ErrChanged
	}
	return ErrNotFound
}

// AllowPendingTool is the owner's decision to always allow what a pending
// request asked for. In one transaction it closes the request, without a
// session, and makes sure that a rule covers its key and tool with any
// arguments: an existing one, or draft, narrowed to exactly these two. It
// returns the ID of that rule.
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
	id, err := matchToolRule(ctx, tx, keyID, t, nil, time.Now)
	if errors.Is(err, ErrNotFound) {
		draft.Schedule = nil
		draft.AllKeys, draft.KeyIDs, draft.Tools, draft.Patterns = false, []string{keyID}, []ToolTarget{t}, nil
		if err := insertToolRule(ctx, tx, &draft); err != nil {
			return "", err
		}
		id, err = matchToolRule(ctx, tx, keyID, t, nil, time.Now) // not for a revoked key or one without the server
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
