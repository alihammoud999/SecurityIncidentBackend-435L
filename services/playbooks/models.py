"""Data access for the ``playbooks`` and ``response_actions`` tables."""

from database import Repository


class PlaybookRepository(Repository):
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


class ResponseActionRepository(Repository):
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
