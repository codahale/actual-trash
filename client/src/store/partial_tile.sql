-- A disposable prefix for the checkpoint in head. Absence is a cache miss.
CREATE TABLE partial_tile (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    frames BLOB NOT NULL
) STRICT;
PRAGMA user_version = 4;
