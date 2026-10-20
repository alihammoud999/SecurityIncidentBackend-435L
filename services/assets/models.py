"""Data access for the ``assets`` table."""

from database import Repository


class AssetRepository(Repository):
    table = "assets"
    id_column = "asset_id"
    columns = ("asset_name", "asset_type", "ip_address", "operating_system", "owner_id", "department",
               "location", "criticality_level", "status", "created_date")
