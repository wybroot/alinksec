-- One observation per minute in a rolling 60-slot window, independent of external metrics.
CREATE TABLE IF NOT EXISTS t_host_sample (
    agent_id VARCHAR(64) NOT NULL REFERENCES t_agent(agent_id) ON DELETE CASCADE,
    slot INTEGER NOT NULL CHECK (slot BETWEEN 0 AND 59),
    sampled_at BIGINT NOT NULL,
    cpu_percent REAL,
    mem_percent REAL,
    process_count INTEGER,
    uptime_sec BIGINT,
    PRIMARY KEY (agent_id, slot)
);
CREATE INDEX IF NOT EXISTS idx_host_sample_latest ON t_host_sample(agent_id, sampled_at DESC);
