-- Identifies the server and the token endpoint that a stored token belongs to.
-- Empty for tokens from before this migration, until the next start of serve.
ALTER TABLE upstream_tokens ADD COLUMN server TEXT NOT NULL DEFAULT '';
