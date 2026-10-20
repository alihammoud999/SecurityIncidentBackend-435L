-- Security Incident Detection and Response Management System - database schema.
--
-- Shared by all 9 services. Every statement uses IF NOT EXISTS, so this file is
-- executed safely on every server start. If you change a table, delete
-- security_system.db (or run `flask --app app reset-db`) to recreate it.
--
-- The allowed values in the CHECK constraints must match common/constants.py.
-- Dates are stored as ISO-8601 UTC text, e.g. 2026-10-20T18:30:00Z.

PRAGMA foreign_keys = ON;

-- Service 1: Users and Identity Management
CREATE TABLE IF NOT EXISTS users (
    user_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    full_name       TEXT NOT NULL,
    username        TEXT NOT NULL UNIQUE,
    email           TEXT NOT NULL UNIQUE,
    password_hash   TEXT NOT NULL,
    department      TEXT NOT NULL,
    role            TEXT NOT NULL CHECK (role IN ('admin', 'analyst', 'employee', 'auditor')),
    account_status  TEXT NOT NULL DEFAULT 'Active'
                    CHECK (account_status IN ('Active', 'Inactive', 'Suspended')),
    created_date    TEXT NOT NULL,
    last_login_date TEXT
);

-- Service 2: Asset Management
CREATE TABLE IF NOT EXISTS assets (
    asset_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_name        TEXT NOT NULL,
    asset_type        TEXT NOT NULL CHECK (asset_type IN
                      ('Server', 'Workstation', 'Database', 'Application', 'Network Device', 'Cloud Resource')),
    ip_address        TEXT NOT NULL,
    operating_system  TEXT,
    owner_id          INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    department        TEXT NOT NULL,
    location          TEXT,
    criticality_level TEXT NOT NULL CHECK (criticality_level IN ('Low', 'Medium', 'High', 'Critical')),
    status            TEXT NOT NULL DEFAULT 'Active'
                      CHECK (status IN ('Active', 'Inactive', 'Under Maintenance')),
    created_date      TEXT NOT NULL
);

-- Service 3: Incident Management
CREATE TABLE IF NOT EXISTS incidents (
    incident_id         INTEGER PRIMARY KEY AUTOINCREMENT,
    title               TEXT NOT NULL,
    description         TEXT NOT NULL,
    category            TEXT NOT NULL,
    severity            TEXT NOT NULL CHECK (severity IN ('Low', 'Medium', 'High', 'Critical')),
    reporter_id         INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    asset_id            INTEGER REFERENCES assets(asset_id) ON DELETE SET NULL,
    assigned_analyst_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    status              TEXT NOT NULL DEFAULT 'Open' CHECK (status IN
                        ('Open', 'Under Investigation', 'Mitigated', 'Resolved', 'Closed')),
    creation_date       TEXT NOT NULL,
    resolution_date     TEXT
);

CREATE TABLE IF NOT EXISTS investigation_notes (
    note_id            INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id        INTEGER NOT NULL REFERENCES incidents(incident_id) ON DELETE CASCADE,
    analyst_id         INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    note_content       TEXT NOT NULL,
    creation_timestamp TEXT NOT NULL
);

-- Service 4: Threat Intelligence
CREATE TABLE IF NOT EXISTS threats (
    threat_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    threat_type    TEXT NOT NULL CHECK (threat_type IN
                   ('IP Address', 'Domain', 'File Hash', 'Malware Signature', 'Other')),
    threat_value   TEXT NOT NULL,
    description    TEXT NOT NULL,
    severity_level TEXT NOT NULL CHECK (severity_level IN ('Low', 'Medium', 'High', 'Critical')),
    source         TEXT NOT NULL,
    date_added     TEXT NOT NULL,
    UNIQUE (threat_type, threat_value)            -- no duplicate indicators
);

-- Service 5: Security Audit Logging
CREATE TABLE IF NOT EXISTS logs (
    log_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id         INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    username        TEXT,                         -- snapshot, kept even if the user is deleted
    action          TEXT NOT NULL,
    description     TEXT,
    timestamp       TEXT NOT NULL,
    severity_level  TEXT NOT NULL CHECK (severity_level IN ('Information', 'Warning', 'Error', 'Critical')),
    related_service TEXT
);

-- Audit logs must never be modified after creation. The only UPDATE allowed is
-- the automatic "user_id -> NULL" done by the foreign key when a user is deleted.
CREATE TRIGGER IF NOT EXISTS logs_are_immutable
BEFORE UPDATE ON logs
WHEN NOT (
    NEW.user_id IS NULL
    AND NEW.log_id = OLD.log_id
    AND NEW.username IS OLD.username
    AND NEW.action = OLD.action
    AND NEW.description IS OLD.description
    AND NEW.timestamp = OLD.timestamp
    AND NEW.severity_level = OLD.severity_level
    AND NEW.related_service IS OLD.related_service
)
BEGIN
    SELECT RAISE(ABORT, 'Audit logs cannot be modified');
END;

-- Service 7: Vulnerability Management
CREATE TABLE IF NOT EXISTS vulnerabilities (
    vulnerability_id  INTEGER PRIMARY KEY AUTOINCREMENT,
    title             TEXT NOT NULL,
    description       TEXT NOT NULL,
    cve_identifier    TEXT NOT NULL,
    cvss_score        REAL NOT NULL CHECK (cvss_score >= 0 AND cvss_score <= 10),
    severity_level    TEXT NOT NULL CHECK (severity_level IN ('Low', 'Medium', 'High', 'Critical')),
    affected_asset_id INTEGER NOT NULL REFERENCES assets(asset_id) ON DELETE CASCADE,
    discovery_source  TEXT NOT NULL,
    status            TEXT NOT NULL DEFAULT 'Open' CHECK (status IN
                      ('Open', 'Under Investigation', 'In Progress', 'Resolved', 'Closed')),
    creation_date     TEXT NOT NULL,
    resolution_date   TEXT
);

-- Service 8: Notification and Alert Management
CREATE TABLE IF NOT EXISTS notifications (
    notification_id   INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id           INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
    title             TEXT NOT NULL,
    message           TEXT NOT NULL,
    notification_type TEXT NOT NULL CHECK (notification_type IN
                      ('Incident Assignment', 'Security Alert', 'System Notification',
                       'Threat Alert', 'Vulnerability Alert')),
    severity_level    TEXT NOT NULL CHECK (severity_level IN ('Low', 'Medium', 'High', 'Critical')),
    status            TEXT NOT NULL DEFAULT 'Unread' CHECK (status IN ('Unread', 'Read')),
    creation_date     TEXT NOT NULL,
    read_date         TEXT
);

-- Service 9: Security Playbook and Response Automation
CREATE TABLE IF NOT EXISTS playbooks (
    playbook_id       INTEGER PRIMARY KEY AUTOINCREMENT,
    playbook_name     TEXT NOT NULL,
    description       TEXT NOT NULL,
    incident_category TEXT NOT NULL,
    severity_level    TEXT NOT NULL CHECK (severity_level IN ('Low', 'Medium', 'High', 'Critical')),
    created_by        INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    creation_date     TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS response_actions (
    action_id          INTEGER PRIMARY KEY AUTOINCREMENT,
    playbook_id        INTEGER NOT NULL REFERENCES playbooks(playbook_id) ON DELETE CASCADE,
    action_description TEXT NOT NULL,
    step_number        INTEGER NOT NULL CHECK (step_number > 0),
    status             TEXT NOT NULL DEFAULT 'Pending'
                       CHECK (status IN ('Pending', 'In Progress', 'Completed')),
    assigned_user_id   INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
    completion_date    TEXT,
    UNIQUE (playbook_id, step_number)             -- keeps the action order unambiguous
);

-- Service 6 (Security Reports) has no table of its own: it reads the other services.
