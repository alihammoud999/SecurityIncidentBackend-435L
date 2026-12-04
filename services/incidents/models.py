"""Data access for the ``incidents`` and ``investigation_notes`` tables."""

import os

from database import Repository, is_storable_id, row_to_dict

#: SQL file with this service's indexes, created when the service starts.
INDEXES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "indexes.sql")

#: Incident columns plus the reporter, assigned analyst and affected asset names.
INCIDENTS_WITH_NAMES = """
    SELECT i.*,
           r.username   AS reporter_username,
           a.username   AS assigned_analyst_username,
           s.asset_name AS affected_asset_name
    FROM incidents i
    LEFT JOIN users r  ON r.user_id = i.reporter_id
    LEFT JOIN users a  ON a.user_id = i.assigned_analyst_id
    LEFT JOIN assets s ON s.asset_id = i.asset_id
"""


class IncidentRepository(Repository):
    table = "incidents"
    id_column = "incident_id"
    columns = ("title", "description", "category", "severity", "reporter_id", "asset_id",
               "assigned_analyst_id", "status", "creation_date", "resolution_date")

    def find_all_with_names(self):
        """Return every incident with reporter, analyst and asset names."""
        rows = self.db.execute(INCIDENTS_WITH_NAMES + " ORDER BY i.incident_id").fetchall()
        return [dict(row) for row in rows]

    def find_with_notes(self, incident_id):
        """Return one incident with its names and all of its investigation notes.

        :return: The incident, or ``None`` if it does not exist
        :rtype: dict
        """
        if not is_storable_id(incident_id):        # e.g. /incidents/99999999999999999999
            return None
        incident = row_to_dict(self.db.execute(
            INCIDENTS_WITH_NAMES + " WHERE i.incident_id = ?", (incident_id,)
        ).fetchone())
        if incident is not None:
            incident["investigation_notes"] = InvestigationNoteRepository().find_by_incident(incident_id)
        return incident


class InvestigationNoteRepository(Repository):
    table = "investigation_notes"
    id_column = "note_id"
    columns = ("incident_id", "analyst_id", "note_content", "creation_timestamp")

    def find_by_incident(self, incident_id):
        """Return an incident's notes, oldest first, with the author's username."""
        rows = self.db.execute(
            "SELECT n.*, u.username AS analyst_username FROM investigation_notes n"
            " LEFT JOIN users u ON u.user_id = n.analyst_id"
            " WHERE n.incident_id = ? ORDER BY n.note_id",
            (incident_id,),
        ).fetchall()
        return [dict(row) for row in rows]
