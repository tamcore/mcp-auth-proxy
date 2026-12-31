-- An empty revision marks a config client (including every pre-migration row).
-- Portal revisions change on every write, even for a reused client ID.
ALTER TABLE oauth_clients ADD COLUMN portal_revision TEXT NOT NULL DEFAULT '';

-- Link the identity before a code has been exchanged and after a token expires.
-- For older grants the access token still identifies the client.
ALTER TABLE keys ADD COLUMN oauth_client_id TEXT;
CREATE INDEX idx_keys_oauth_client ON keys(oauth_client_id) WHERE oauth_client_id IS NOT NULL;
