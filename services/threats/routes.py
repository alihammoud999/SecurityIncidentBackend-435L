"""Service 4: Threat Intelligence.

Stores threat indicators (malicious IPs, domains, file hashes, ...).
Duplicate (threat_type, threat_value) pairs must be rejected (409); the
database also enforces this with a UNIQUE constraint.
Validate values with ``validate_threat_value(threat_type, value)``.
TODO (service owner): implement each route and put your full name in @author.
"""

from flask import Blueprint

from common.auth import author, require_roles
from common.constants import Role
from common.errors import NotImplementedYet
from services.threats.models import ThreatRepository

bp = Blueprint("threats", __name__)
threats = ThreatRepository()


@bp.route("/threats", methods=["POST"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def add_threat():
    """Add Threat Indicator (threat_type, threat_value, description, severity_level, source)."""
    raise NotImplementedYet("Add Threat Indicator")


@bp.route("/threats", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def get_all_threats():
    """Retrieve All Threat Indicators."""
    raise NotImplementedYet("Retrieve All Threat Indicators")


@bp.route("/threats/<int:threat_id>", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def get_threat(threat_id):
    """Retrieve Specific Threat Indicator."""
    raise NotImplementedYet("Retrieve Specific Threat Indicator")


# The spec's per-endpoint list omits the Auditor here, but the Auditor role
# description says auditors "can search threat indicators", so it is allowed.
@bp.route("/threats/search", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def search_threats():
    """Search Threat Indicators by threat_type, threat_value, severity_level, source."""
    raise NotImplementedYet("Search Threat Indicators")


@bp.route("/threats/<int:threat_id>", methods=["PUT"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def update_threat(threat_id):
    """Update Threat Information (description, severity_level, source)."""
    raise NotImplementedYet("Update Threat Information")


@bp.route("/threats/<int:threat_id>", methods=["DELETE"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def delete_threat(threat_id):
    """Delete Threat Indicator."""
    raise NotImplementedYet("Delete Threat Indicator")
