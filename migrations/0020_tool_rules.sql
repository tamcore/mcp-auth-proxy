-- Rules of an owner that let calls skip the one-time code. provider identifies
-- the server behind a name and the user's link there, so a replacement of the
-- same name and another linked account never match.
-- all_keys is a stored choice: a rule without keys covers none.
CREATE TABLE tool_rules (
    id         TEXT PRIMARY KEY,
    user_id    TEXT NOT NULL REFERENCES users (id),
    name       TEXT NOT NULL,
    all_keys   INTEGER NOT NULL CHECK (all_keys IN (0, 1)),
    created_at TEXT NOT NULL
) STRICT;
CREATE INDEX idx_tool_rules_user ON tool_rules (user_id);

CREATE TABLE tool_rule_keys (
    rule_id TEXT NOT NULL REFERENCES tool_rules (id) ON DELETE CASCADE,
    key_id  TEXT NOT NULL REFERENCES keys (id) ON DELETE CASCADE,
    PRIMARY KEY (rule_id, key_id)
) STRICT;

CREATE TABLE tool_rule_tools (
    rule_id  TEXT NOT NULL REFERENCES tool_rules (id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider <> ''),
    server   TEXT NOT NULL,
    tool     TEXT NOT NULL CHECK (tool <> ''),
    PRIMARY KEY (rule_id, provider, tool)
) STRICT;

-- The server that a blocked call was for. Empty for older requests and for a
-- server that could not be identified; no rule can be made from those.
ALTER TABLE challenges ADD COLUMN provider TEXT NOT NULL DEFAULT '';

-- Identifies a link of an account. A refresh keeps it, a new link gets another one.
ALTER TABLE upstream_tokens ADD COLUMN link_id TEXT NOT NULL DEFAULT '';
UPDATE upstream_tokens SET link_id = lower(hex(randomblob(16)));
