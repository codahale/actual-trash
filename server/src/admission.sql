-- Operator policy is supplied at startup. Only successful admissions persist.
CREATE TABLE admission (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    through BLOB NOT NULL CHECK(length(through) = 8),
    total INTEGER NOT NULL CHECK(total BETWEEN 0 AND 4294967295)
) STRICT;
INSERT INTO admission VALUES(1, zeroblob(8), 0);

CREATE TABLE admission_id (
    id BLOB PRIMARY KEY CHECK(length(id) = 64),
    used INTEGER NOT NULL CHECK(used BETWEEN 1 AND 4294967295)
) STRICT, WITHOUT ROWID;
PRAGMA user_version = 2;
