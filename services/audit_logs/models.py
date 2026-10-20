"""Data access for the ``logs`` table.

Logs are append-only: there is deliberately no update method, and the
``logs_are_immutable`` trigger in ``schema.sql`` blocks UPDATE statements.
Most logs are written automatically by ``common/audit.py``.
"""

from database import Repository


class LogRepository(Repository):
    table = "logs"
    id_column = "log_id"
    columns = ("user_id", "username", "action", "description", "timestamp", "severity_level", "related_service")

    def update(self, record_id, data):
        raise PermissionError("Audit logs cannot be modified")

    def find_by_user(self, user_id):
        """Return every log recorded for ``user_id``, oldest first (empty list if none)."""
        return self.search(exact={"user_id": user_id})
