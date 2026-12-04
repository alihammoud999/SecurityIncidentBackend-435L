-- Indexes of the Users service, created when the service starts (IF NOT EXISTS: safe on every start).
--
-- Logins, registrations and GET /users/<username> find a user by username or email
-- ignoring case (COLLATE NOCASE). The UNIQUE constraints in schema.sql create indexes
-- with SQLite's default case-sensitive collation, which cannot serve those lookups,
-- so every lookup read the whole users table ("SCAN users"). These indexes use the
-- same collation as the queries ("SEARCH users USING INDEX ...").

CREATE INDEX IF NOT EXISTS idx_users_username_nocase ON users (username COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_users_email_nocase ON users (email COLLATE NOCASE);
