"""Data access for the ``assets`` table."""

import os

from database import Repository, is_storable_id, row_to_dict

#: SQL file with this service's indexes, created when the service starts.
INDEXES_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "indexes.sql")

#: Asset columns plus the owner's username and full name.
ASSETS_WITH_OWNER = """
    SELECT a.*, u.username AS owner_username, u.full_name AS owner_name
    FROM assets a
    LEFT JOIN users u ON u.user_id = a.owner_id
"""


class AssetRepository(Repository):
    table = "assets"
    id_column = "asset_id"
    columns = ("asset_name", "asset_type", "ip_address", "operating_system", "owner_id", "department",
               "location", "criticality_level", "status", "created_date")

    def find_all_with_owner(self):
        """Return every asset with its owner's username and name."""
        rows = self.db.execute(ASSETS_WITH_OWNER + " ORDER BY a.asset_id").fetchall()
        return [dict(row) for row in rows]

    def find_with_relations(self, asset_id):
        """Return one asset with its owner, related incidents and related vulnerabilities.

        :return: The asset, or ``None`` if it does not exist
        :rtype: dict
        """
        if not is_storable_id(asset_id):      # e.g. /assets/99999999999999999999 cannot exist
            return None
        asset = row_to_dict(self.db.execute(ASSETS_WITH_OWNER + " WHERE a.asset_id = ?", (asset_id,)).fetchone())
        if asset is None:
            return None
        asset["related_incidents"] = [dict(row) for row in self.db.execute(
            "SELECT incident_id, title, severity, status FROM incidents WHERE asset_id = ? ORDER BY incident_id",
            (asset_id,),
        )]
        asset["related_vulnerabilities"] = [dict(row) for row in self.db.execute(
            "SELECT vulnerability_id, title, cve_identifier, severity_level, status FROM vulnerabilities"
            " WHERE affected_asset_id = ? ORDER BY vulnerability_id",
            (asset_id,),
        )]
        return asset
