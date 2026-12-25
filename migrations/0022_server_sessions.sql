-- A session covers all servers of the key, or exactly one server. Existing
-- sessions keep their scope, all servers, and their end.
CREATE TABLE sessions_new (
    key_id      TEXT NOT NULL REFERENCES keys (id),
    all_servers INTEGER NOT NULL CHECK (all_servers IN (0, 1)),
    server      TEXT NOT NULL,
    provider    TEXT NOT NULL,
    created_at  TEXT NOT NULL,
    expires_at  TEXT NOT NULL,
    origin      TEXT NOT NULL CHECK (origin IN ('otp', 'approve')),
    PRIMARY KEY (key_id, provider),
    CHECK ((all_servers = 1) = (server = '') AND (all_servers = 1) = (provider = ''))
) STRICT;
INSERT INTO sessions_new SELECT key_id, 1, '', '', created_at, expires_at, origin FROM sessions;
DROP TABLE sessions;
ALTER TABLE sessions_new RENAME TO sessions;

-- The name of the server of a request. Its approval now covers this server only,
-- but the notifications of open requests promised the whole key. They end here,
-- and the next call of the client makes a new request.
ALTER TABLE challenges ADD COLUMN server TEXT NOT NULL DEFAULT '';
UPDATE challenges SET status = CASE
    WHEN substr(expires_at, 1, 19) < strftime('%Y-%m-%dT%H:%M:%S', 'now') THEN 'exhausted' ELSE 'superseded' END
WHERE status = 'pending';
