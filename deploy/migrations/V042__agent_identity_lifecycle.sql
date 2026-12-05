-- BKL-031: unified Agent identity lifecycle, nonce replay protection, certificate serial binding, rotation, revocation and recovery
ALTER TABLE t_enroll_token ADD COLUMN target_agent_id VARCHAR(64);
ALTER TABLE t_enroll_token ADD COLUMN note VARCHAR(255);
ALTER TABLE t_enroll_token ADD COLUMN revoked_at BIGINT;
ALTER TABLE t_enroll_token ADD COLUMN revoked_by BIGINT;

ALTER TABLE t_agent ADD COLUMN identity_contract INTEGER NOT NULL DEFAULT 0;
ALTER TABLE t_agent ADD COLUMN pending_cert_serial VARCHAR(64);
ALTER TABLE t_agent ADD COLUMN cert_expires_at BIGINT;
ALTER TABLE t_agent ADD COLUMN cert_rotated_at BIGINT;
ALTER TABLE t_agent ADD COLUMN revoked_at BIGINT;
ALTER TABLE t_agent ADD COLUMN revoke_reason VARCHAR(255);

CREATE TABLE IF NOT EXISTS t_enroll_nonce (
  nonce           VARCHAR(128) PRIMARY KEY,
  token_hash      VARCHAR(64)  NOT NULL,
  machine_id      VARCHAR(128),
  agent_id        VARCHAR(64)  NOT NULL,
  retry_count     INTEGER      NOT NULL DEFAULT 0,
  finalized       BOOLEAN      NOT NULL DEFAULT FALSE,
  created_at_ms   BIGINT       NOT NULL,
  expires_at_ms   BIGINT       NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_enroll_nonce_agent ON t_enroll_nonce(agent_id);
CREATE INDEX IF NOT EXISTS idx_enroll_nonce_expires ON t_enroll_nonce(expires_at_ms);

CREATE TABLE IF NOT EXISTS t_agent_cert (
  cert_serial     VARCHAR(64)  PRIMARY KEY,
  agent_id        VARCHAR(64)  NOT NULL,
  status          VARCHAR(32)  NOT NULL,
  rotation_id     VARCHAR(64),
  command_id      VARCHAR(64),
  issued_by       BIGINT,
  issued_at_ms    BIGINT       NOT NULL,
  expires_at_ms   BIGINT       NOT NULL,
  activated_at_ms BIGINT,
  revoked_at_ms   BIGINT,
  revoke_reason   VARCHAR(255),
  deadline_at_ms  BIGINT
);
CREATE INDEX IF NOT EXISTS idx_agent_cert_agent ON t_agent_cert(agent_id, status);
CREATE INDEX IF NOT EXISTS idx_agent_cert_rotation ON t_agent_cert(rotation_id);

INSERT INTO t_agent_cert (cert_serial, agent_id, status, issued_at_ms, expires_at_ms)
SELECT LOWER(cert_serial), agent_id,
       CASE WHEN status IN (3, 4) OR deleted = TRUE THEN 'revoked' ELSE 'active' END,
       0, 0
FROM t_agent
WHERE cert_serial IS NOT NULL AND cert_serial <> ''
ON CONFLICT (cert_serial) DO NOTHING;
