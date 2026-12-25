-- Identifies the server, the token endpoint and the issuer that a stored token belongs to.
-- Empty for tokens from before this migration, until the next start of serve: it
-- sets the configured server, or "unknown" if the upstream is not configured.
ALTER TABLE upstream_tokens ADD COLUMN server TEXT NOT NULL DEFAULT '';
