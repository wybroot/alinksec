-- Existing codes keep their ungrouped behavior. Do not silently detach a live code.
ALTER TABLE t_enroll_token ADD COLUMN group_id BIGINT REFERENCES t_host_group(id);
CREATE INDEX IF NOT EXISTS idx_enroll_token_group ON t_enroll_token(group_id);
