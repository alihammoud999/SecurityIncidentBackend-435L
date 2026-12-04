-- Service 9 (Taha Ramadan), Sprint 2 optimisation (Req 4): indexes applied when the service starts.
-- Case-insensitive duplicate-name check when a playbook is created.
CREATE INDEX IF NOT EXISTS idx_playbooks_name_nocase ON playbooks (playbook_name COLLATE NOCASE);
-- Playbooks of one incident category (recommendations).
CREATE INDEX IF NOT EXISTS idx_playbooks_category_nocase ON playbooks (incident_category COLLATE NOCASE);
