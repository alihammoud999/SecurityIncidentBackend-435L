"""Data access for the ``users`` table."""

import os

from database import Repository

#: SQL file with this service's indexes, created when the service starts.
INDEXES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "indexes.sql")


class UserRepository(Repository):
    table = "users"
    id_column = "user_id"
    columns = ("full_name", "username", "email", "password_hash", "department", "role",
               "account_status", "created_date", "last_login_date")
    #: Every column except ``password_hash``: what may be sent to a client.
    public_columns = ("user_id",) + tuple(column for column in columns if column != "password_hash")

    def find_by_username(self, username):
        """Return the user with this username (case-insensitive), or ``None``."""
        row = self.db.execute("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
        return dict(row) if row else None

    def find_by_email(self, email):
        """Return the user with this email (case-insensitive), or ``None``."""
        row = self.db.execute("SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email,)).fetchone()
        return dict(row) if row else None

    def find_all_public(self):
        """Return every user without the password hash, ordered by id.

        The hash is never read from the database, so each row is built once
        (instead of reading it and then copying every row without it).
        """
        rows = self.db.execute(f"SELECT {', '.join(self.public_columns)} FROM users ORDER BY user_id")
        return [dict(row) for row in rows]

    @staticmethod
    def to_public(user):
        """Return the user without the password hash (safe to send in a response)."""
        if user is None:
            return None
        return {key: value for key, value in user.items() if key != "password_hash"}

