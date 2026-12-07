-- BKL-047: unified data retention lifecycle, archive manifest and cleanup run visibility
CREATE TABLE IF NOT EXISTS t_retention_run (
  id                      VARCHAR(64)  PRIMARY KEY,
  domain                  VARCHAR(32)  NOT NULL,
  trigger_type            VARCHAR(24)  NOT NULL,
  status                  VARCHAR(24)  NOT NULL,
  dry_run                 BOOLEAN      NOT NULL DEFAULT FALSE,
  archive_path            VARCHAR(512),
  archive_sha256          VARCHAR(64),
  archived_rows           BIGINT       NOT NULL DEFAULT 0,
  deleted_rows            BIGINT       NOT NULL DEFAULT 0,
  reclaimed_bytes         BIGINT       NOT NULL DEFAULT 0,
  skipped_referenced_rows BIGINT       NOT NULL DEFAULT 0,
  error                   VARCHAR(512),
  started_at_ms           BIGINT       NOT NULL,
  finished_at_ms          BIGINT       NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_retention_run_domain_started
  ON t_retention_run (domain, started_at_ms DESC);
