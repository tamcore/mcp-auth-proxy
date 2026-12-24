-- A request that a newer request or a change of the key's authorization
-- replaced is 'superseded': neither denied by the owner nor expired.
CREATE TABLE challenges_new (
    id         TEXT PRIMARY KEY,
    key_id     TEXT NOT NULL REFERENCES keys (id),
    otp_hash   TEXT NOT NULL,
    tool_name  TEXT NOT NULL,
    status     TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'denied', 'exhausted', 'superseded')),
    attempts   INTEGER NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL
) STRICT;
INSERT INTO challenges_new SELECT id, key_id, otp_hash, tool_name, status, attempts, created_at, expires_at FROM challenges;
DROP TABLE challenges;
ALTER TABLE challenges_new RENAME TO challenges;
CREATE INDEX idx_challenges_key_status ON challenges (key_id, status);
