-- Entries of a whitelist rule that also need conditions on the arguments. They
-- have their own table, so that one without its conditions never counts as an
-- unconditional one. pattern is an exact tool, or a pattern for future tools.
CREATE TABLE tool_rule_conditions (
    rule_id    TEXT NOT NULL REFERENCES tool_rules (id) ON DELETE CASCADE,
    provider   TEXT NOT NULL CHECK (provider <> ''),
    server     TEXT NOT NULL,
    pattern    TEXT NOT NULL CHECK (pattern <> ''),
    conditions TEXT NOT NULL CHECK (conditions <> ''),
    PRIMARY KEY (rule_id, provider, pattern, conditions)
) STRICT;
