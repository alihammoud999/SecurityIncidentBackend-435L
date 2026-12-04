-- Service 8 (Taha Ramadan): extra table for the Third-Party Notification Provider enhancement.
-- Applied when the service starts (run.py) and before the first delivery (providers.py),
-- so the shared schema.sql does not need to change.

CREATE TABLE IF NOT EXISTS notification_deliveries (
    delivery_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    notification_id     INTEGER NOT NULL REFERENCES notifications(notification_id) ON DELETE CASCADE,
    channel             TEXT NOT NULL CHECK (channel IN ('email', 'sms')),
    recipient           TEXT NOT NULL,
    status              TEXT NOT NULL CHECK (status IN ('Sent', 'Failed')),
    attempts            INTEGER NOT NULL CHECK (attempts > 0),
    provider_message_id TEXT,
    last_error          TEXT,
    last_attempt_date   TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_deliveries_notification ON notification_deliveries (notification_id);
