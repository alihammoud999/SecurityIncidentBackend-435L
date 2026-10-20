"""Data access for the ``incidents`` and ``investigation_notes`` tables."""

from database import Repository


class IncidentRepository(Repository):
    table = "incidents"
    id_column = "incident_id"
    columns = ("title", "description", "category", "severity", "reporter_id", "asset_id",
               "assigned_analyst_id", "status", "creation_date", "resolution_date")


class InvestigationNoteRepository(Repository):
    table = "investigation_notes"
    id_column = "note_id"
    columns = ("incident_id", "analyst_id", "note_content", "creation_timestamp")
