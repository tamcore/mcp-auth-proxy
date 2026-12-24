-- One rendered create form makes one key. The record outlives the key, so the
-- form stays used after the key was revoked and removed.
CREATE TABLE key_submissions (
    key_id     TEXT PRIMARY KEY,
    created_at TEXT NOT NULL
) STRICT;
