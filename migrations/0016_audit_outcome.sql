-- How a recorded call ended; rows from before this column have no answer.
ALTER TABLE audit_log ADD COLUMN outcome TEXT NOT NULL DEFAULT ''
    CHECK (outcome IN ('', 'success', 'tool_error', 'failed'));

-- Nine fraction digits in every time, as new rows have, so that the text sorts
-- as time for the retention cutoff and for paging.
UPDATE audit_log SET created_at = substr(created_at, 1, 19) || '.' ||
    substr(rtrim(substr(created_at, 21), 'Z') || '000000000', 1, 9) || 'Z';
