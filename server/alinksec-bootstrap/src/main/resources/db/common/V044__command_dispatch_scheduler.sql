-- BKL-027: unified command batch scheduling, priority fairness and restart-recoverable throttling
ALTER TABLE t_command ADD COLUMN priority SMALLINT NOT NULL DEFAULT 50;
ALTER TABLE t_command ADD COLUMN batch_id VARCHAR(64);
ALTER TABLE t_command ADD COLUMN batch_index INTEGER NOT NULL DEFAULT 0;
ALTER TABLE t_command ADD COLUMN not_before_ms BIGINT NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_cmd_dispatch_due
  ON t_command (status, priority, not_before_ms, created_at, id);

CREATE INDEX IF NOT EXISTS idx_cmd_batch_status
  ON t_command (batch_id, status);
