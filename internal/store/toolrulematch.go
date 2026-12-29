package store

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"time"

	"github.com/tamcore/mcp-auth-proxy/internal/toolselect"
)

// MatchToolRule returns the ID of a rule that lets the key make the call, or
// ErrNotFound. One entry of one rule must cover all of it. Without a call, only
// entries without conditions count. It reads the key's current state, so a
// revoked key, a disabled owner or a server taken from the key never matches.
func (s *Store) MatchToolRule(ctx context.Context, keyID string, t ToolTarget, call *toolselect.Call) (string, error) {
	return matchToolRule(ctx, s.db, keyID, t, call, time.Now)
}

// ruleQuerier is the database or a transaction on it.
type ruleQuerier interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

func matchToolRule(ctx context.Context, q ruleQuerier, keyID string, t ToolTarget,
	call *toolselect.Call, now func() time.Time) (string, error) {
	match, err := matchToolGrant(ctx, q, keyID, t, call, now)
	return match.ID, err
}

// ToolGrant carries the requirements of the one rule that matched the call.
type ToolGrant struct {
	ID       string
	Schedule *Schedule
}

// MatchToolGrant prefers a complete grant that does not need a read-only
// hint. Only a grant that relies on the hint should wait for discovery.
func (s *Store) MatchToolGrant(ctx context.Context, keyID string, t ToolTarget,
	call *toolselect.Call) (ToolGrant, error) {
	return matchToolGrant(ctx, s.db, keyID, t, call, time.Now)
}

// An entry that cannot be read covers nothing. Its error counts if no
// other one matches.
func matchToolGrant(ctx context.Context, q ruleQuerier, keyID string, t ToolTarget,
	call *toolselect.Call, now func() time.Time) (ToolGrant, error) {
	rows, err := q.QueryContext(ctx, `
SELECT r.id, e.pattern, e.kind, e.conditions, `+scheduleJSON+` FROM keys k
JOIN users u ON u.id = k.user_id AND u.disabled = 0
JOIN tool_rules r ON r.user_id = k.user_id `+scheduleJoin+`
JOIN (
    SELECT rule_id, tool AS pattern, 0 AS kind, '' AS conditions FROM tool_rule_tools
        WHERE provider = ?1 AND server = ?2 AND tool = ?3
    UNION ALL
    SELECT rule_id, pattern, 1, '' FROM tool_rule_patterns WHERE provider = ?1 AND server = ?2
    UNION ALL
    SELECT rule_id, pattern, 2, conditions FROM tool_rule_conditions
        WHERE provider = ?1 AND server = ?2 AND (pattern = ?3 OR instr(pattern, '*') > 0)
) e ON e.rule_id = r.id
WHERE k.id = ?4 AND k.revoked_at IS NULL
    AND EXISTS (SELECT 1 FROM json_each(k.upstreams) WHERE value = ?2)
    AND (r.all_keys = 1 OR EXISTS (SELECT 1 FROM tool_rule_keys c WHERE c.rule_id = r.id AND c.key_id = k.id))
ORDER BY coalesce(s.read_only, 0), e.kind, r.rowid`, t.Provider, t.Server, t.Tool, keyID)
	if err != nil {
		return ToolGrant{}, fmt.Errorf("store: match tool rule: %w", err)
	}
	defer func() { _ = rows.Close() }()
	var unreadable error
	for rows.Next() {
		var id, window string
		var e ruleEntry
		if err := rows.Scan(&id, &e.pattern, &e.kind, &e.conditions, &window); err != nil {
			return ToolGrant{}, fmt.Errorf("store: scan tool rule: %w", err)
		}
		covered, err := e.covers(t.Tool, call)
		if covered {
			if schedule, ok := allowedWindow(window, call, now); ok {
				return ToolGrant{ID: id, Schedule: schedule}, nil
			}
		}
		if err != nil {
			unreadable = cmp.Or(unreadable, fmt.Errorf("store: read the conditions of rule %s: %w", id, err))
		}
	}
	if err := rows.Err(); err != nil {
		return ToolGrant{}, fmt.Errorf("store: match tool rule: %w", err)
	}
	return ToolGrant{}, cmp.Or(unreadable, ErrNotFound)
}

const (
	exactEntry = iota
	patternEntry
	conditionalEntry
)

type ruleEntry struct {
	pattern, conditions string
	kind                int
}

func (e ruleEntry) covers(tool string, call *toolselect.Call) (bool, error) {
	switch {
	case e.kind == exactEntry:
		return true, nil // the query compared the name
	case !toolselect.Match(e.pattern, tool):
		return false, nil
	case e.kind == patternEntry:
		return true, nil
	case call == nil:
		return false, nil
	}
	conditions, err := toolselect.ParseConditions(e.conditions)
	if err != nil {
		return false, err
	}
	holds, _ := conditions.Hold(call.Arguments, toolselect.ReadSchema(call.Schema))
	return holds, nil
}

// A nil call is the Always allow lookup. A timed grant can never satisfy it.
func allowedWindow(raw string, call *toolselect.Call, now func() time.Time) (*Schedule, bool) {
	if raw == "null" {
		return nil, true
	}
	if call == nil {
		return nil, false
	}
	var s Schedule
	return &s, json.Unmarshal([]byte(raw), &s) == nil && (!s.ReadOnly || call.ReadOnly) && s.Active(now())
}
