-- Patterns of a whitelist rule that also cover tools which the server offers
-- later. A pattern without this choice is not stored: tool_rule_tools has the
-- exact tools that the owner selected with it. Existing rows stay exact.
CREATE TABLE tool_rule_patterns (
    rule_id  TEXT NOT NULL REFERENCES tool_rules (id) ON DELETE CASCADE,
    provider TEXT NOT NULL CHECK (provider <> ''),
    server   TEXT NOT NULL,
    pattern  TEXT NOT NULL CHECK (instr(pattern, '*') > 0),
    PRIMARY KEY (rule_id, provider, pattern)
) STRICT;
