-- Indexes of the Incident Management service, created when the service starts
-- (IF NOT EXISTS: safe on every start). Enhancement: Database Indexing.
-- Measured with profiling/benchmark_indexes.py (results in profiling/indexes.txt).

-- Every incident response (GET /incidents/<id>, assign, status update, create) lists the
-- incident's investigation notes. Without this index SQLite reads every note of every incident.
CREATE INDEX IF NOT EXISTS idx_investigation_notes_incident_id ON investigation_notes (incident_id);

-- Deleting a user sets reporter_id / assigned_analyst_id / analyst_id to NULL on their incidents
-- and notes (ON DELETE SET NULL). SQLite has to find those rows: without these indexes it reads
-- the whole incidents and investigation_notes tables for every deleted user.
-- They also serve "incidents reported by / assigned to a user" lookups.
CREATE INDEX IF NOT EXISTS idx_incidents_reporter_id ON incidents (reporter_id);
CREATE INDEX IF NOT EXISTS idx_incidents_assigned_analyst_id ON incidents (assigned_analyst_id);
CREATE INDEX IF NOT EXISTS idx_investigation_notes_analyst_id ON investigation_notes (analyst_id);

-- incidents (asset_id) is indexed by the Asset service (services/assets/indexes.sql).
