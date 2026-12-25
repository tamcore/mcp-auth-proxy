-- Wrong one-time codes of a key since its last session, over all its requests,
-- and the time until which no code of the key is accepted.
ALTER TABLE keys ADD COLUMN code_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE keys ADD COLUMN code_wait_until TEXT;
-- When the last request was created that was denied or used up, until a new one:
-- the row of the request itself can be deleted before a new one may go out.
ALTER TABLE keys ADD COLUMN request_closed_at TEXT;
