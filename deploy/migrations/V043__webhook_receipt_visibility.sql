-- BKL-037: webhook provider receipt verification, rate-limit backoff and final failure visibility
ALTER TABLE t_notify_channel ADD COLUMN provider VARCHAR(24) NOT NULL DEFAULT 'generic';

ALTER TABLE t_alert_notify_delivery ADD COLUMN delivery_status VARCHAR(24) NOT NULL DEFAULT 'retrying';
ALTER TABLE t_alert_notify_delivery ADD COLUMN http_status INTEGER;
ALTER TABLE t_alert_notify_delivery ADD COLUMN receipt_code VARCHAR(64);
ALTER TABLE t_alert_notify_delivery ADD COLUMN receipt_excerpt VARCHAR(512);

UPDATE t_alert_notify_delivery
SET delivery_status = CASE
  WHEN delivered_at IS NOT NULL THEN 'delivered'
  WHEN attempts >= 5 THEN 'exhausted'
  ELSE 'retrying'
END;

CREATE INDEX IF NOT EXISTS idx_alert_notify_status
  ON t_alert_notify_delivery (delivery_status, attempted_at);
