"""Service 2: Asset Management.

Manages organizational assets (servers, workstations, databases, ...) that
may be affected by incidents and vulnerabilities.
"""

from flask import Blueprint, request

from common.audit import log_event
from common.auth import author, require_roles
from common.constants import AssetStatus, AssetType, LogSeverity, Role, Severity
from common.errors import NotFound, ValidationError
from common.responses import get_json_body, success
from common.validators import (clean_optional_string, clean_string, reject_unknown_fields,
                               reject_unknown_search_params, require_fields, validate_choice, validate_ip,
                               validate_positive_int)
from database import create_indexes_on_start, get_db, utc_now
from services.assets.models import INDEXES_FILE, AssetRepository
from services.users.models import UserRepository

bp = Blueprint("assets", __name__)
assets = AssetRepository()
users = UserRepository()
create_indexes_on_start(bp, INDEXES_FILE)

# Each change is saved together with its audit log record in ONE commit (commit=False,
# then get_db().commit()): every commit waits for the disk (profiling showed two commits
# per request took about half of the service's time), and a change is never saved
# without its audit record.

REQUIRED_FIELDS = ("asset_name", "asset_type", "ip_address", "department", "owner_id", "criticality_level")
OPTIONAL_FIELDS = ("operating_system", "location", "status")
UPDATABLE_FIELDS = ("asset_name", "owner_id", "department", "criticality_level", "status")
#: Search parameters matched exactly (fixed values) and partially (free text).
SEARCH_EXACT = ("asset_type", "criticality_level", "status")
SEARCH_PARTIAL = ("asset_name", "ip_address", "department")
SEARCH_CHOICES = {"asset_type": AssetType.ALL, "criticality_level": Severity.ALL, "status": AssetStatus.ALL}


def _validate_owner(owner_id):
    """Check that ``owner_id`` is the id of an existing user."""
    validate_positive_int(owner_id, "owner_id")
    if users.find_by_id(owner_id) is None:
        raise ValidationError(f"owner_id {owner_id} does not match any user")
    return owner_id


def _get_asset_or_404(asset_id):
    asset = assets.find_by_id(asset_id)
    if asset is None:
        raise NotFound(f"Asset with id {asset_id} not found")
    return asset


@bp.route("/assets", methods=["POST"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN)
def add_asset():
    """Add New Asset.

    Request body: ``asset_name, asset_type, ip_address, department, owner_id, criticality_level``
    and optionally ``operating_system, location, status`` (default ``Active``).
    Responses: ``201`` created, ``400`` validation error, ``403`` not admin.
    """
    data = get_json_body()
    reject_unknown_fields(data, REQUIRED_FIELDS + OPTIONAL_FIELDS)
    require_fields(data, REQUIRED_FIELDS)

    asset = assets.insert({
        "asset_name": clean_string(data["asset_name"], "asset_name", max_length=100),
        "asset_type": validate_choice(data["asset_type"], "asset_type", AssetType.ALL),
        "ip_address": validate_ip(data["ip_address"]),
        "operating_system": clean_optional_string(data.get("operating_system"), "operating_system", 100),
        "owner_id": _validate_owner(data["owner_id"]),
        "department": clean_string(data["department"], "department", max_length=100),
        "location": clean_optional_string(data.get("location"), "location", 100),
        "criticality_level": validate_choice(data["criticality_level"], "criticality_level", Severity.ALL),
        "status": validate_choice(data.get("status", AssetStatus.ACTIVE), "status", AssetStatus.ALL),
        "created_date": utc_now(),
    }, commit=False)
    log_event("ASSET_CREATED", f"Asset #{asset['asset_id']} '{asset['asset_name']}' created "
                               f"(criticality {asset['criticality_level']})", commit=False)
    get_db().commit()
    return success(assets.find_with_relations(asset["asset_id"]), "Asset created successfully", 201)


@bp.route("/assets/<int:asset_id>", methods=["PUT"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN)
def update_asset(asset_id):
    """Update Asset Information.

    Request body (any of): ``asset_name, owner_id, department, criticality_level, status``.
    The response contains the updated asset and a ``changes`` object with the
    old and new value of every changed field.
    Responses: ``200`` updated, ``400`` validation error, ``403`` not admin, ``404`` not found.
    """
    data = get_json_body()
    reject_unknown_fields(data, UPDATABLE_FIELDS)
    asset = _get_asset_or_404(asset_id)

    changes = {}
    if "asset_name" in data:
        changes["asset_name"] = clean_string(data["asset_name"], "asset_name", max_length=100)
    if "owner_id" in data:
        changes["owner_id"] = _validate_owner(data["owner_id"])
    if "department" in data:
        changes["department"] = clean_string(data["department"], "department", max_length=100)
    if "criticality_level" in data:
        changes["criticality_level"] = validate_choice(data["criticality_level"], "criticality_level", Severity.ALL)
    if "status" in data:
        changes["status"] = validate_choice(data["status"], "status", AssetStatus.ALL)

    updated = assets.update(asset_id, changes, commit=False)
    differences = {field: {"old": asset[field], "new": updated[field]}
                   for field in changes if asset[field] != updated[field]}
    log_event("ASSET_UPDATED", f"Asset #{asset_id} '{updated['asset_name']}' updated: "
                               + (", ".join(f"{field} '{d['old']}' -> '{d['new']}'"
                                            for field, d in differences.items()) or "no changes"),
              commit=False)
    get_db().commit()
    return success({"asset": assets.find_with_relations(asset_id), "changes": differences},
                   "Asset updated successfully")


@bp.route("/assets/<int:asset_id>", methods=["DELETE"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN)
def delete_asset(asset_id):
    """Delete Asset (Security Administrator only).

    Incidents that referenced the asset keep existing (their ``asset_id`` becomes
    null); the asset's vulnerabilities are deleted with it.
    Responses: ``200`` deleted, ``403`` not admin, ``404`` not found.
    """
    asset = _get_asset_or_404(asset_id)
    assets.delete(asset_id, commit=False)
    log_event("ASSET_DELETED", f"Asset #{asset_id} '{asset['asset_name']}' deleted", severity=LogSeverity.WARNING,
              commit=False)
    get_db().commit()
    return success(message=f"Asset '{asset['asset_name']}' deleted successfully")


@bp.route("/assets", methods=["GET"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN, Role.AUDITOR)
def get_all_assets():
    """Retrieve All Assets: a list of assets with criticality, status and owner."""
    all_assets = assets.find_all_with_owner()
    return success(all_assets, f"{len(all_assets)} asset(s) found")


@bp.route("/assets/<int:asset_id>", methods=["GET"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def get_asset(asset_id):
    """Retrieve Specific Asset, including its owner, related incidents and related vulnerabilities.

    Responses: ``200`` found, ``404`` not found.
    """
    asset = assets.find_with_relations(asset_id)
    if asset is None:
        raise NotFound(f"Asset with id {asset_id} not found")
    return success(asset)


@bp.route("/assets/search", methods=["GET"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def search_assets():
    """Search Assets with query-string parameters, combined with AND.

    * ``asset_type``, ``criticality_level``, ``status``: exact match (must be a valid value)
    * ``asset_name``, ``ip_address``, ``department``: case-insensitive partial match

    Example: ``/assets/search?asset_type=Server&department=IT``
    Responses: ``200`` with the matching assets (possibly empty), ``400`` invalid parameter.
    """
    params = request.args.to_dict()
    reject_unknown_search_params(params, SEARCH_PARTIAL + SEARCH_EXACT)

    exact = {field: validate_choice(params[field], field, SEARCH_CHOICES[field])
             for field in SEARCH_EXACT if field in params}
    partial = {field: clean_string(params[field], field) for field in SEARCH_PARTIAL if field in params}
    results = assets.search(exact=exact, partial=partial)
    return success(results, f"{len(results)} asset(s) match the search")
