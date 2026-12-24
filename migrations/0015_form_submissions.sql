-- A rendered form with a submission ID works once. The record outlives what the
-- form created, so a key form stays used after its key was removed.
CREATE TABLE form_submissions (
    id         TEXT PRIMARY KEY,
    created_at TEXT NOT NULL
) STRICT;
