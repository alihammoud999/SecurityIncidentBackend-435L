"""Data access for the ``users`` table."""

from database import Repository


class UserRepository(Repository):
    table = "users"
    id_column = "user_id"
    columns = ("full_name", "username", "email", "password_hash", "department", "role",
               "account_status", "created_date", "last_login_date")

    def find_by_username(self, username):
        """Return the user with this username (case-insensitive), or ``None``."""
        row = self.db.execute("SELECT * FROM users WHERE username = ? COLLATE NOCASE", (username,)).fetchone()
        return dict(row) if row else None

    def find_by_email(self, email):
        """Return the user with this email (case-insensitive), or ``None``."""
        row = self.db.execute("SELECT * FROM users WHERE email = ? COLLATE NOCASE", (email,)).fetchone()
        return dict(row) if row else None

    @staticmethod
    def to_public(user):
        """Return the user without the password hash (safe to send in a response)."""
        if user is None:
            return None
        return {key: value for key, value in user.items() if key != "password_hash"}
