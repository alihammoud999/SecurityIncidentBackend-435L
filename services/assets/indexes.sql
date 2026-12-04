-- Indexes of the Asset Management service, created when the service starts
-- (IF NOT EXISTS: safe on every start). Enhancement: Database Indexing.
-- Measured with profiling/benchmark_indexes.py (results in profiling/indexes.txt).

-- GET /assets/<id> lists the asset's incidents and vulnerabilities. Without these two
-- indexes SQLite reads the whole incidents and vulnerabilities tables for every request.
-- Deleting an asset needs the same lookups (ON DELETE SET NULL / CASCADE).
CREATE INDEX IF NOT EXISTS idx_incidents_asset_id ON incidents (asset_id);
CREATE INDEX IF NOT EXISTS idx_vulnerabilities_affected_asset_id ON vulnerabilities (affected_asset_id);

-- The assets a user owns. Deleting a user sets owner_id to NULL on their assets,
-- which needs this lookup.
CREATE INDEX IF NOT EXISTS idx_assets_owner_id ON assets (owner_id);

-- /assets/search?asset_type=...&criticality_level=... (e.g. every Critical Server).
-- Single-value indexes on asset_type, criticality_level or status were measured and
-- NOT added: each value matches a large share of all assets, so they gave no gain.
CREATE INDEX IF NOT EXISTS idx_assets_type_criticality ON assets (asset_type, criticality_level);
