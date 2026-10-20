"""Data access for the ``threats`` table."""

from database import Repository


class ThreatRepository(Repository):
    table = "threats"
    id_column = "threat_id"
    columns = ("threat_type", "threat_value", "description", "severity_level", "source", "date_added")
