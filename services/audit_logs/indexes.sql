-- Indexes of the Security Audit Logging service, created when the service starts
-- (IF NOT EXISTS: safe on every start). Karim Zarzour, Sprint 2 optimization (Req 4).
--
-- Profiling with 20,000 logs showed every search reading the whole logs table
-- ("SCAN logs"): GET /logs/user/<id>, /logs/search?user_id=..., ?username=... and the
-- date searches. The logs table is the fastest-growing table of the system (every login,
-- change and denied request adds a row), so these scans get slower every day.
-- With these indexes SQLite jumps to the matching rows ("SEARCH logs USING INDEX ...").

CREATE INDEX IF NOT EXISTS idx_logs_user_id ON logs (user_id);
CREATE INDEX IF NOT EXISTS idx_logs_username ON logs (username);
CREATE INDEX IF NOT EXISTS idx_logs_timestamp ON logs (timestamp);
