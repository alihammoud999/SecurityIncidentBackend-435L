"""Data access for the ``playbooks`` and ``response_actions`` tables."""

from database import Repository


class PlaybookRepository(Repository):
    table = "playbooks"
    id_column = "playbook_id"
    columns = ("playbook_name", "description", "incident_category", "severity_level", "created_by",
               "creation_date")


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
