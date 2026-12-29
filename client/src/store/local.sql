-- Version 2. Version 1 owners may still be using external keys.
ALTER TABLE owners ADD COLUMN signing_seed BLOB CHECK(length(signing_seed) = 32);
ALTER TABLE owners ADD COLUMN retention INTEGER NOT NULL DEFAULT 2 CHECK(retention BETWEEN 0 AND 255);

-- Only retired keys have a retirement generation. Determine active vs
-- pending from the owner's public keys, including on a submission retry.
CREATE TABLE receivers (
    owner BLOB NOT NULL REFERENCES owners(id),
    ek BLOB NOT NULL CHECK(length(ek) = 1568),
    seed BLOB NOT NULL CHECK(length(seed) = 64),
    retired INTEGER CHECK(retired > 0),
    PRIMARY KEY(owner, ek),
    UNIQUE(owner, retired)
) STRICT, WITHOUT ROWID;

CREATE TABLE contacts (
    nickname TEXT PRIMARY KEY,
    id BLOB NOT NULL CHECK(length(id) = 64)
) STRICT, WITHOUT ROWID;

PRAGMA user_version = 2;
