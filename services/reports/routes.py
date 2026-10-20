"""Service 6: Security Reports.

Generates statistics from the other services. The spec requires the data to
come *from the other services*, so collect it through their APIs with
:class:`~common.service_client.ServiceClient` (which forwards the caller's token)::

    client = ServiceClient()
    users = client.get("/users")
    incidents = client.get("/incidents")

This service has no table of its own. Run the server with ``python app.py``
to test it (service-to-service calls need a real running server).
TODO (service owner): implement each route and put your full name in @author.
"""

from flask import Blueprint

from common.auth import author, require_roles
from common.constants import Role
from common.errors import NotImplementedYet

bp = Blueprint("reports", __name__)


@bp.route("/reports/summary", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.AUDITOR)
def summary_report():
    """Generate Security Summary Report (users, assets, open_incidents, critical_threats, ...)."""
    raise NotImplementedYet("Generate Security Summary Report")


@bp.route("/reports/incidents", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.AUDITOR)
def incident_report():
    """Generate Incident Report (total, by severity, by status)."""
    raise NotImplementedYet("Generate Incident Report")


@bp.route("/reports/assets", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.AUDITOR)
def asset_report():
    """Generate Asset Report (total, critical assets, by type)."""
    raise NotImplementedYet("Generate Asset Report")


@bp.route("/reports/threats", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.AUDITOR)
def threat_report():
    """Generate Threat Report (total, by severity, by type, recently added)."""
    raise NotImplementedYet("Generate Threat Report")


@bp.route("/reports/vulnerabilities", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.AUDITOR)
def vulnerability_report():
    """Generate Vulnerability Report (total, by severity, by status, critical)."""
    raise NotImplementedYet("Generate Vulnerability Report")


@bp.route("/reports/activity", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.AUDITOR)
def activity_report():
    """Generate Activity Report (total activities, logins, failed logins, most performed actions)."""
    raise NotImplementedYet("Generate Activity Report")
