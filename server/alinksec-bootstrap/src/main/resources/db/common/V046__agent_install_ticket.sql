-- Installation commands inherit the registration limit and expiry of the selected batch. Keep redeemed digests for historical host attribution.
CREATE TABLE IF NOT EXISTS t_enroll_install_ticket (
    ticket_hash VARCHAR(64) PRIMARY KEY,
    token_id BIGINT NOT NULL REFERENCES t_enroll_token(id) ON DELETE CASCADE,
    expires_at_ms BIGINT NOT NULL,
    reusable BOOLEAN NOT NULL DEFAULT FALSE,
    redeemed BOOLEAN NOT NULL DEFAULT FALSE
);
CREATE INDEX IF NOT EXISTS idx_install_ticket_token ON t_enroll_install_ticket(token_id);
CREATE INDEX IF NOT EXISTS idx_install_ticket_expiry ON t_enroll_install_ticket(redeemed, expires_at_ms);
CREATE INDEX IF NOT EXISTS idx_enroll_nonce_hash ON t_enroll_nonce(token_hash);
