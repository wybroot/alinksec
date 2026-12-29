-- SQLite cannot drop an inline UNIQUE constraint. Preserve IDs and the original sequence.
CREATE TABLE upgrade_package_v50 (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    version VARCHAR(64) NOT NULL,
    platform VARCHAR(32) NOT NULL,
    package_key VARCHAR(200) NOT NULL,
    sha256 VARCHAR(64) NOT NULL,
    size BIGINT NOT NULL,
    notes TEXT,
    uploaded_by BIGINT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE(version, platform)
);
INSERT INTO upgrade_package_v50(id,version,platform,package_key,sha256,size,notes,uploaded_by,created_at)
SELECT id,version,platform,package_key,sha256,size,notes,uploaded_by,created_at FROM t_agent_upgrade_package;
UPDATE sqlite_sequence SET seq=MAX(seq, COALESCE((SELECT seq FROM sqlite_sequence WHERE name='t_agent_upgrade_package'),0))
WHERE name='upgrade_package_v50';
DROP TABLE t_agent_upgrade_package;
ALTER TABLE upgrade_package_v50 RENAME TO t_agent_upgrade_package;
