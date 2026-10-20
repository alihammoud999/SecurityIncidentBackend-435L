"""Service 7: Vulnerability Management.

Tracks vulnerabilities on assets through their lifecycle:
Open -> Under Investigation -> In Progress -> Resolved -> Closed
(enforce with ``validate_transition(current, new, VulnerabilityStatus.LIFECYCLE)``).
Use ``validate_cve`` and ``validate_cvss`` for the CVE id and CVSS score.
TODO (service owner): implement each route and put your full name in @author.
"""

from flask import Blueprint

from common.auth import author, require_roles
from common.constants import Role
from common.errors import NotImplementedYet
from services.vulnerabilities.models import VulnerabilityRepository

bp = Blueprint("vulnerabilities", __name__)
vulnerabilities = VulnerabilityRepository()


@bp.route("/vulnerabilities", methods=["POST"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def add_vulnerability():
    """Add New Vulnerability (title, description, cve_identifier, cvss_score, severity_level,
    affected_asset_id, discovery_source)."""
    raise NotImplementedYet("Add New Vulnerability")


@bp.route("/vulnerabilities", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def get_all_vulnerabilities():
    """Retrieve All Vulnerabilities."""
    raise NotImplementedYet("Retrieve All Vulnerabilities")


@bp.route("/vulnerabilities/<int:vulnerability_id>", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def get_vulnerability(vulnerability_id):
    """Retrieve Specific Vulnerability."""
    raise NotImplementedYet("Retrieve Specific Vulnerability")


@bp.route("/vulnerabilities/<int:vulnerability_id>", methods=["PUT"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST)
def update_vulnerability(vulnerability_id):
    """Update Vulnerability Information (description, severity_level, status, cvss_score, resolution_date)."""
    raise NotImplementedYet("Update Vulnerability Information")


@bp.route("/vulnerabilities/search", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def search_vulnerabilities():
    """Search Vulnerabilities by cve_identifier, severity_level, affected_asset_id, status."""
    raise NotImplementedYet("Search Vulnerabilities")


@bp.route("/vulnerabilities/<int:vulnerability_id>", methods=["DELETE"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def delete_vulnerability(vulnerability_id):
    """Delete Vulnerability."""
    raise NotImplementedYet("Delete Vulnerability")
