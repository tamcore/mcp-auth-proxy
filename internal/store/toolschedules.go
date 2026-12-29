package store

import (
	"context"
	"database/sql"
	"errors"
)

// Only a NULL link is unrestricted. A missing or foreign schedule produces a
// non-nil, invalid window that cannot allow calls.
const scheduleJSON = `CASE WHEN r.schedule_id IS NULL THEN 'null' ELSE json_object(
 'ID',r.schedule_id,'UserID',s.user_id,'Name',s.name,'Start',s.start_at,'Zone',s.zone,
 'Repeat',s.recurrence,'Minutes',s.minutes,'ReadOnly',json(CASE WHEN s.read_only = 0 THEN 'false' ELSE 'true' END),
 'Revision',s.revision) END`

const scheduleJoin = ` LEFT JOIN tool_schedules s ON s.id = r.schedule_id AND s.user_id = r.user_id `

func (s *Store) ListSchedules(ctx context.Context, userID string) ([]*Schedule, error) {
	rows, err := s.db.QueryContext(ctx, `
SELECT id,user_id,name,start_at,zone,recurrence,minutes,read_only,revision
FROM tool_schedules WHERE user_id = ? ORDER BY name,id`, userID)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var out []*Schedule
	for rows.Next() {
		var a Schedule
		if err := rows.Scan(&a.ID, &a.UserID, &a.Name, &a.Start, &a.Zone, &a.Repeat,
			&a.Minutes, &a.ReadOnly, &a.Revision); err != nil {
			return nil, err
		}
		out = append(out, &a)
	}
	return out, rows.Err()
}

// SaveSchedule creates a schedule with revision zero or updates only the
// version the owner reviewed, including the rules linked to it.
func (s *Store) SaveSchedule(ctx context.Context, a *Schedule) error {
	if err := a.Validate(); err != nil {
		return err
	}
	if a.Revision == 0 {
		err := changeOne(ctx, s.db, `
INSERT INTO tool_schedules (id,user_id,name,start_at,zone,recurrence,minutes,read_only) VALUES (?,?,?,?,?,?,?,?)`,
			a.ID, a.UserID, a.Name, a.Start, a.Zone, a.Repeat, a.Minutes, a.ReadOnly)
		if err != nil {
			return err
		}
	} else {
		err := changeOne(ctx, s.db, `
UPDATE tool_schedules SET name=?,start_at=?,zone=?,recurrence=?,minutes=?,read_only=?,revision=revision+1
WHERE id=? AND user_id=? AND revision=?`,
			a.Name, a.Start, a.Zone, a.Repeat, a.Minutes, a.ReadOnly, a.ID, a.UserID, a.Revision)
		if errors.Is(err, ErrNotFound) {
			return ErrChanged
		}
		if err != nil {
			return err
		}
	}
	a.Revision++
	return nil
}

// DeleteSchedule removes only an unlinked schedule at the revision the owner confirmed.
func (s *Store) DeleteSchedule(ctx context.Context, userID, id string, revision int64) error {
	err := changeOne(ctx, s.db, `DELETE FROM tool_schedules WHERE id=? AND user_id=? AND revision=?
 AND NOT EXISTS (SELECT 1 FROM tool_rules WHERE schedule_id=tool_schedules.id)`, id, userID, revision)
	if errors.Is(err, ErrNotFound) {
		var exists bool
		if err := s.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tool_schedules WHERE id=? AND user_id=?)`,
			id, userID).Scan(&exists); err != nil {
			return err
		}
		if exists {
			return ErrChanged
		}
	}
	return err
}

// Moving a provider changes child entries without touching tool_rules, so
// the normal rule triggers do not invalidate open schedule editors.
func invalidateMovedSchedules(ctx context.Context, tx *sql.Tx, userID string, scope Scope) error {
	_, err := tx.ExecContext(ctx, `
UPDATE tool_schedules SET revision = revision + 1
WHERE user_id = ?1 AND id IN (
    SELECT schedule_id FROM tool_rules WHERE user_id = ?1 AND id IN (
        SELECT rule_id FROM tool_rule_tools WHERE provider = ?2 AND server = ?3
        UNION ALL SELECT rule_id FROM tool_rule_patterns WHERE provider = ?2 AND server = ?3
        UNION ALL SELECT rule_id FROM tool_rule_conditions WHERE provider = ?2 AND server = ?3
    )
)`, userID, scope.Provider, scope.Server)
	return err
}

func (s *Schedule) link() any {
	if s == nil {
		return nil
	}
	return s.ID
}

// Check both sides of a change inside the same transaction as the rule.
// In particular an old form must never silently remove a new time limit.
func (r *ToolRule) checkSchedules(ctx context.Context, tx *sql.Tx) error {
	for _, s := range []*Schedule{r.PreviousSchedule, r.Schedule} {
		if s == nil {
			continue
		}
		var revision int64
		err := tx.QueryRowContext(ctx, `SELECT revision FROM tool_schedules WHERE id=? AND user_id=?`,
			s.ID, r.UserID).Scan(&revision)
		if isNoRows(err) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if revision != s.Revision {
			return ErrChanged
		}
	}
	return nil
}
