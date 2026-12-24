-- Wrong one-time codes of a key since its last session, over all its requests,
-- and the time until which no code of the key is accepted.
ALTER TABLE keys ADD COLUMN code_failures INTEGER NOT NULL DEFAULT 0;
ALTER TABLE keys ADD COLUMN code_wait_until TEXT;
