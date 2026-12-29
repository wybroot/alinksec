-- Latest profile per registered identity. Existing Agents keep their prior registration.
ALTER TABLE t_agent ADD COLUMN hardware_sequence BIGINT NOT NULL DEFAULT 0;
ALTER TABLE t_agent ADD COLUMN hardware_json TEXT;
ALTER TABLE t_agent ADD COLUMN resources_at BIGINT NOT NULL DEFAULT 0;
ALTER TABLE t_agent ADD COLUMN resources_json TEXT;
