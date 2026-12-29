-- One trusted deployment per database. Protocol counters are big-endian u64s.
-- Finish initialization with partial_tile.sql (also the v3 migration).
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
    pending BLOB CHECK(length(pending) IN (7293, 8861)),
    retention INTEGER NOT NULL DEFAULT 2 CHECK(retention BETWEEN 0 AND 255),
    signing_seed BLOB CHECK(length(signing_seed) = 32),
    signing_vk BLOB CHECK(length(signing_vk) = 2592),
    yubikey_serial INTEGER CHECK(yubikey_serial BETWEEN 1 AND 4294967295),
    yubikey_slot INTEGER CHECK(yubikey_slot BETWEEN 0x82 AND 0x95 OR yubikey_slot IN (0x9a,0x9c,0x9d,0x9e)),
    enclave_key BLOB CHECK(length(enclave_key) BETWEEN 1 AND 65536),
    -- An owner can have a software seed, one hardware binding, or neither.
    CHECK((yubikey_serial IS NULL) = (yubikey_slot IS NULL)),
    CHECK((yubikey_serial IS NOT NULL) + (enclave_key IS NOT NULL) = (signing_vk IS NOT NULL)),
    CHECK(signing_seed IS NULL OR signing_vk IS NULL)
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
