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

-- Earlier versions left a request pending beside a session that was granted
-- after it or was still live when it was created. Such a request is superseded,
-- or expired if its deadline had passed at the grant. A request made after the
-- session ended stays pending. The substr expressions give RFC 3339 UTC times
-- a fixed width of nine fraction digits, so that the text sorts as time.
UPDATE challenges SET status = CASE
    WHEN substr(s.created_at, 1, 19) || substr(rtrim(substr(s.created_at, 21), 'Z') || '000000000', 1, 9)
        < substr(challenges.expires_at, 1, 19) || substr(rtrim(substr(challenges.expires_at, 21), 'Z') || '000000000', 1, 9)
    THEN 'superseded' ELSE 'exhausted' END
FROM sessions s
WHERE s.key_id = challenges.key_id AND challenges.status = 'pending'
    AND substr(challenges.created_at, 1, 19) || substr(rtrim(substr(challenges.created_at, 21), 'Z') || '000000000', 1, 9)
        < substr(s.expires_at, 1, 19) || substr(rtrim(substr(s.expires_at, 21), 'Z') || '000000000', 1, 9);
