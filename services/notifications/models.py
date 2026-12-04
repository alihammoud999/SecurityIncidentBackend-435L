"""Data access for the ``notifications`` table."""

from database import Repository


class OneTransactionMixin:
    """Sprint 2 optimisation (Req 4): write without committing.

    ``Repository.insert``/``update`` commit after every statement, and ``log_event`` commits
    again, so one request paid for several disk syncs. ``add``/``change`` leave the commit to
    the route, which commits once at the end: faster, and the record and its audit log entry
    are saved together or not at all.
    """

    def add(self, data):
        """Insert a record inside the current transaction and return it (with its new id)."""
        self._check_columns(data)
        cursor = self.db.execute(
            f"INSERT INTO {self.table} ({', '.join(data)}) VALUES ({', '.join('?' for _ in data)})",
            list(data.values()),
        )
        return self.find_by_id(cursor.lastrowid)

    def change(self, record_id, data):
        """Update a record inside the current transaction and return it (``None`` if missing)."""
        if not data:
            return self.find_by_id(record_id)
        self._check_columns(data)
        self.db.execute(
            f"UPDATE {self.table} SET {', '.join(f'{column} = ?' for column in data)} WHERE {self.id_column} = ?",
            [*data.values(), record_id],
        )
        return self.find_by_id(record_id)


class NotificationRepository(OneTransactionMixin, Repository):
    table = "notifications"
    id_column = "notification_id"
    columns = ("user_id", "title", "message", "notification_type", "severity_level", "status",
               "creation_date", "read_date")
