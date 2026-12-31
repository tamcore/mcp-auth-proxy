-- An absent link preserves the previous, unrestricted timing. A schedule
-- cannot be deleted while a rule uses it: that would broaden the rule.
CREATE TABLE tool_schedules (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users (id),
    name       TEXT NOT NULL,
    start_at   TEXT NOT NULL,
    zone       TEXT NOT NULL,
    recurrence TEXT NOT NULL CHECK (recurrence IN ('once', 'daily', 'weekly', 'yearly')),
    minutes    INTEGER NOT NULL CHECK (minutes BETWEEN 1 AND 1440),
    read_only  INTEGER NOT NULL CHECK (read_only IN (0, 1)),
    revision   INTEGER NOT NULL DEFAULT 1
) STRICT;
CREATE INDEX idx_schedules_user ON tool_schedules (user_id);
ALTER TABLE tool_rules ADD COLUMN schedule_id TEXT REFERENCES tool_schedules (id) ON DELETE RESTRICT;
CREATE INDEX idx_rules_schedule ON tool_rules (schedule_id);

-- Invalidate an open schedule editor if the set of grants it would affect
-- changes. Rule replacement always updates the parent in the same transaction.
CREATE TRIGGER linked_rule_added AFTER INSERT ON tool_rules WHEN NEW.schedule_id IS NOT NULL
BEGIN
    UPDATE tool_schedules SET revision = revision + 1 WHERE id = NEW.schedule_id;
END;
CREATE TRIGGER linked_rule_changed AFTER UPDATE ON tool_rules
WHEN OLD.schedule_id IS NOT NULL OR NEW.schedule_id IS NOT NULL
BEGIN
    UPDATE tool_schedules SET revision = revision + 1 WHERE id IN (OLD.schedule_id, NEW.schedule_id);
END;
CREATE TRIGGER linked_rule_removed AFTER DELETE ON tool_rules WHEN OLD.schedule_id IS NOT NULL
BEGIN
    UPDATE tool_schedules SET revision = revision + 1 WHERE id = OLD.schedule_id;
END;
