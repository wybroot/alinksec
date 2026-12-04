-- REV-022: persist process instance start time and Agent process_action_contract
ALTER TABLE t_asset_process ADD COLUMN create_time_ms BIGINT NOT NULL DEFAULT 0;
ALTER TABLE t_agent ADD COLUMN process_action_contract INTEGER NOT NULL DEFAULT 0;
