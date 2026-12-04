"""Data access for the ``playbooks`` and ``response_actions`` tables."""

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


class PlaybookRepository(OneTransactionMixin, Repository):
    table = "playbooks"
    id_column = "playbook_id"
    columns = ("playbook_name", "description", "incident_category", "severity_level", "created_by",
               "creation_date")

    def find_by_name(self, name):
        """Return the playbook with this name (case-insensitive), or ``None``."""
        row = self.db.execute("SELECT * FROM playbooks WHERE playbook_name = ? COLLATE NOCASE", (name,)).fetchone()
        return dict(row) if row else None

    def find_all_with_progress(self):
        """Return every playbook with its number of actions and of completed actions."""
        rows = self.db.execute(
            "SELECT p.*, COUNT(a.action_id) AS total_actions,"
            " COALESCE(SUM(a.status = 'Completed'), 0) AS completed_actions"
            " FROM playbooks p LEFT JOIN response_actions a ON a.playbook_id = p.playbook_id"
            " GROUP BY p.playbook_id ORDER BY p.playbook_id"
        ).fetchall()
        return [dict(row) for row in rows]


class ResponseActionRepository(OneTransactionMixin, Repository):
    table = "response_actions"
    id_column = "action_id"
    columns = ("playbook_id", "action_description", "step_number", "status", "assigned_user_id",
               "completion_date")

    def find_by_playbook(self, playbook_id):
        """Return a playbook's actions in step order."""
        rows = self.db.execute(
            "SELECT * FROM response_actions WHERE playbook_id = ? ORDER BY step_number", (playbook_id,)
        ).fetchall()
        return [dict(row) for row in rows]

    def last_step(self, playbook_id):
        """Return the highest step number of a playbook (0 if it has no actions)."""
        return self.db.execute(
            "SELECT COALESCE(MAX(step_number), 0) FROM response_actions WHERE playbook_id = ?", (playbook_id,)
        ).fetchone()[0]

    def unfinished_before(self, playbook_id, step_number):
        """Return the earlier steps of a playbook that are not Completed yet."""
        rows = self.db.execute(
            "SELECT * FROM response_actions WHERE playbook_id = ? AND step_number < ? AND status != 'Completed'"
            " ORDER BY step_number", (playbook_id, step_number)
        ).fetchall()
        return [dict(row) for row in rows]
