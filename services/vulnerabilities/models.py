"""Data access for the ``vulnerabilities`` table."""

from database import Repository


class VulnerabilityRepository(Repository):
    table = "vulnerabilities"
    id_column = "vulnerability_id"
    columns = ("title", "description", "cve_identifier", "cvss_score", "severity_level", "affected_asset_id",
               "discovery_source", "status", "creation_date", "resolution_date")
