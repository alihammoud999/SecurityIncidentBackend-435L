"""Data access for the ``threats`` table."""

from database import Repository


class ThreatRepository(Repository):
    table = "threats"
    id_column = "threat_id"
    columns = ("threat_type", "threat_value", "description", "severity_level", "source", "date_added")

    def find_duplicate(self, threat_type, threat_value):
        """Return the existing threat with the same type and value, or ``None``."""
        return self.find_one_where(threat_type=threat_type, threat_value=threat_value)
