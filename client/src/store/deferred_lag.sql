-- Keep the previous freshness encoding and distinguish the two deferral cases.
ALTER TABLE head ADD COLUMN deferred_lag INTEGER NOT NULL DEFAULT 0
    CHECK(deferred_lag = 0 OR (deferred_lag = 1 AND freshness IS 'deferred'));
PRAGMA user_version = 5;
