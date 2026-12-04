-- Service 7 (Taha Ramadan), Sprint 2 optimisation (Req 4): indexes applied when the service starts.
-- Duplicate check "same CVE on the same asset" and search by asset no longer scan the whole table.
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_asset_cve ON vulnerabilities (affected_asset_id, cve_identifier);
-- Search by severity and status (e.g. ?severity_level=Critical&status=Open).
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_severity_status ON vulnerabilities (severity_level, status);
