-- Form submissions compare the revision reviewed by the owner. Replacing
-- a rule updates the parent and all of its entries in one transaction.
ALTER TABLE tool_rules ADD COLUMN revision INTEGER NOT NULL DEFAULT 1 CHECK (revision > 0);

-- Deleting a key also removes its selections via ON DELETE CASCADE.
-- Invalidate the affected rule and (via linked_rule_changed) its schedule.
CREATE TRIGGER removing_selected_key BEFORE DELETE ON keys
BEGIN
    UPDATE tool_rules SET revision = revision + 1
    WHERE id IN (SELECT rule_id FROM tool_rule_keys WHERE key_id = OLD.id);
END;
