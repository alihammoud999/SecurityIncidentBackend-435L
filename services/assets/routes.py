"""Service 2: Asset Management.

Manages organizational assets (servers, workstations, databases, ...).
TODO (service owner): implement each route and put your full name in @author.
"""

from flask import Blueprint

from common.auth import author, require_roles
from common.constants import Role
from common.errors import NotImplementedYet
from services.assets.models import AssetRepository

bp = Blueprint("assets", __name__)
assets = AssetRepository()


@bp.route("/assets", methods=["POST"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def add_asset():
    """Add New Asset (asset_name, asset_type, ip_address, department, owner_id, criticality_level)."""
    raise NotImplementedYet("Add New Asset")


@bp.route("/assets/<int:asset_id>", methods=["PUT"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def update_asset(asset_id):
    """Update Asset Information (asset_name, owner_id, department, criticality_level, status)."""
    raise NotImplementedYet("Update Asset Information")


@bp.route("/assets/<int:asset_id>", methods=["DELETE"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def delete_asset(asset_id):
    """Delete Asset."""
    raise NotImplementedYet("Delete Asset")


@bp.route("/assets", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.AUDITOR)
def get_all_assets():
    """Retrieve All Assets."""
    raise NotImplementedYet("Retrieve All Assets")


@bp.route("/assets/<int:asset_id>", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def get_asset(asset_id):
    """Retrieve Specific Asset."""
    raise NotImplementedYet("Retrieve Specific Asset")


@bp.route("/assets/search", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def search_assets():
    """Search Assets by asset_name, asset_type, ip_address, department, criticality_level
    (query string, e.g. ``/assets/search?asset_type=Server``)."""
    raise NotImplementedYet("Search Assets")
