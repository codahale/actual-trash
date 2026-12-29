-- One trusted deployment per database. Protocol counters are big-endian u64s.
PRAGMA user_version = 1;
PRAGMA application_id = 0x4154434c; -- ATCL

CREATE TABLE head (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    binding BLOB NOT NULL,
    generation INTEGER NOT NULL DEFAULT 0 CHECK(generation >= 0),
    checkpoint BLOB,
    size BLOB NOT NULL DEFAULT X'0000000000000000' CHECK(length(size) = 8),
    roots BLOB NOT NULL DEFAULT X'' CHECK(length(roots) <= 4096 AND length(roots) % 64 = 0),
    freshness TEXT CHECK(freshness IN ('verified', 'shortfall', 'lag', 'deferred', 'unwitnessed')),
    verified_at BLOB CHECK(length(verified_at) = 8)
) STRICT;

-- No sequence number denotes a terminal revocation.
CREATE TABLE identities (
    id BLOB PRIMARY KEY CHECK(length(id) = 64),
    seq BLOB CHECK(length(seq) = 8),
    ek BLOB CHECK(length(ek) = 1568),
    leaf BLOB CHECK(length(leaf) = 64),
    CHECK((seq IS NULL AND ek IS NULL AND leaf IS NULL)
        OR (seq IS NOT NULL AND leaf IS NOT NULL))
) STRICT, WITHOUT ROWID;

CREATE TABLE imported (
    id BLOB PRIMARY KEY CHECK(length(id) = 64)
) STRICT, WITHOUT ROWID;

-- The original signed bytes allow an exact retry even with randomized signing.
CREATE TABLE owners (
    id BLOB PRIMARY KEY CHECK(length(id) = 64),
    active BLOB CHECK(length(active) = 1568),
    pending BLOB CHECK(length(pending) IN (7293, 8861))
) STRICT, WITHOUT ROWID;

CREATE TABLE authorized (
    owner BLOB NOT NULL REFERENCES owners(id),
    leaf BLOB NOT NULL CHECK(length(leaf) = 64),
    PRIMARY KEY(owner, leaf)
) STRICT, WITHOUT ROWID;

CREATE TABLE alerts (
    idx BLOB PRIMARY KEY CHECK(length(idx) = 8),
    owner BLOB NOT NULL REFERENCES owners(id),
    leaf BLOB NOT NULL CHECK(length(leaf) = 64)
) STRICT, WITHOUT ROWID;
