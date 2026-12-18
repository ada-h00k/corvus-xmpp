CREATE TABLE IF NOT EXISTS pending_kex (
    bare_jid TEXT NOT NULL,
    device_id INTEGER NOT NULL,
    backend INTEGER NOT NULL,
    pk_id INTEGER NOT NULL,
    spk_id INTEGER NOT NULL,
    ik BLOB NOT NULL,
    ek BLOB NOT NULL,
    legacy INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (bare_jid, device_id, backend)
);

INSERT OR REPLACE INTO schema_version (version) VALUES (5);
