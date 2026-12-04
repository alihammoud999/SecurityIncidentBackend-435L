-- Service 9 (Taha Ramadan): extra tables for the Incomplete Workflow Alerts enhancement.
-- Applied when the service starts (run.py) and before first use (workflow_alerts.py),
-- so the shared schema.sql does not need to change.

-- When each response action entered each status (the shared table only keeps the current one).
CREATE TABLE IF NOT EXISTS action_status_history (
    history_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id    INTEGER NOT NULL REFERENCES response_actions(action_id) ON DELETE CASCADE,
    playbook_id  INTEGER NOT NULL REFERENCES playbooks(playbook_id) ON DELETE CASCADE,
    status       TEXT NOT NULL CHECK (status IN ('Pending', 'In Progress', 'Completed')),
    changed_by   INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    changed_at   TEXT NOT NULL
);

-- Alerts sent for actions stuck in a status, so the same stuck step is not alerted twice.
CREATE TABLE IF NOT EXISTS workflow_alerts (
    alert_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    action_id        INTEGER NOT NULL REFERENCES response_actions(action_id) ON DELETE CASCADE,
    playbook_id      INTEGER NOT NULL REFERENCES playbooks(playbook_id) ON DELETE CASCADE,
    status_at_alert  TEXT NOT NULL,
    recipient_id     INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    notification_id  INTEGER,
    delivery_status  TEXT NOT NULL CHECK (delivery_status IN ('Sent', 'Failed')),
    error            TEXT,
    alert_date       TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_action_history_action ON action_status_history (action_id, history_id);
CREATE INDEX IF NOT EXISTS idx_workflow_alerts_action ON workflow_alerts (action_id, status_at_alert);
