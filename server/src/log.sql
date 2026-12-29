-- Protocol counters use unsigned big-endian bytes throughout.
CREATE TABLE head (
    singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
    size BLOB NOT NULL CHECK(length(size) = 8),
    roots BLOB NOT NULL CHECK(length(roots) <= 4096 AND length(roots) % 64 = 0),
    root BLOB NOT NULL CHECK(length(root) = 64),
    published BLOB,
    pending BLOB
) STRICT;

-- A present row with no sequence number means irrevocably revoked.
CREATE TABLE identities (
    id BLOB PRIMARY KEY CHECK(length(id) = 64),
    seq BLOB CHECK(length(seq) = 8),
    ek BLOB CHECK(length(ek) = 1568),
    leaf BLOB CHECK(length(leaf) = 64),
    CHECK((seq IS NULL AND ek IS NULL AND leaf IS NULL)
        OR (seq IS NOT NULL AND leaf IS NOT NULL))
) STRICT, WITHOUT ROWID;

-- One immutable row per slot. Level -1 holds framed events.
CREATE TABLE tiles (
    level INTEGER NOT NULL CHECK(level BETWEEN -1 AND 7),
    idx BLOB NOT NULL CHECK(length(idx) = 8),
    slot INTEGER NOT NULL CHECK(slot BETWEEN 1 AND 256),
    data BLOB NOT NULL CHECK(
        (level = -1 AND length(data) BETWEEN 4 AND 16388)
        OR (level >= 0 AND length(data) = 64)),
    PRIMARY KEY(level, idx, slot)
) STRICT, WITHOUT ROWID;
