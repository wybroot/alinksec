-- BKL-035: structured audit action/target/command/outcome enrichment and critical flag
ALTER TABLE t_audit_log ADD COLUMN action VARCHAR(64);
ALTER TABLE t_audit_log ADD COLUMN target_type VARCHAR(32);
ALTER TABLE t_audit_log ADD COLUMN target_id VARCHAR(128);
ALTER TABLE t_audit_log ADD COLUMN command_id VARCHAR(64);
ALTER TABLE t_audit_log ADD COLUMN business_ok BOOLEAN;
ALTER TABLE t_audit_log ADD COLUMN error_code INT;
ALTER TABLE t_audit_log ADD COLUMN critical BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE t_audit_log ADD COLUMN detail_summary VARCHAR(256);

CREATE INDEX IF NOT EXISTS idx_audit_log_action ON t_audit_log(action);
CREATE INDEX IF NOT EXISTS idx_audit_log_command ON t_audit_log(command_id);
CREATE INDEX IF NOT EXISTS idx_audit_log_target ON t_audit_log(target_type, target_id);
