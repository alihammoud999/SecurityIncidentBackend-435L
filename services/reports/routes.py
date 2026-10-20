"""Service 6: Security Reports (developed by Karim Zarzour).

Generates statistics from the other services. The data is collected *from the
other services' APIs* (see :mod:`services.reports.report_builder`), with the
caller's token forwarded, so this service has no table of its own.
If a service the report needs fails, the report fails with ``503`` and a
message naming that service.

Run the server with ``python app.py`` to use it (service-to-service calls need a
real running server).
"""

from flask import Blueprint

from common.auth import author, require_roles
from common.constants import Role
from common.responses import success
from services.reports.report_builder import ReportBuilder, ReportDataSource
from services.threats.signature import DEVELOPER, sign_responses

bp = Blueprint("reports", __name__)
sign_responses(bp)


def _builder():
    return ReportBuilder(ReportDataSource())


@bp.route("/reports/summary", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def summary_report():
    """Generate Security Summary Report.

    ``users``, ``assets``, ``open_incidents`` (status exactly ``Open``), ``critical_threats``,
    plus total incidents, incidents by severity, total threats and the 5 most recent activities.
    Sources: users, assets, incidents, threats and logs services.
    Responses: ``200`` report, ``403`` not allowed, ``503`` a source service failed.
    """
    return success(_builder().summary(), "Security summary report generated successfully")


@bp.route("/reports/incidents", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def incident_report():
    """Generate Incident Report (total, by severity, by status). Source: incidents service."""
    return success(_builder().incidents(), "Incident report generated successfully")


@bp.route("/reports/assets", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def asset_report():
    """Generate Asset Report (total, critical assets, by type). Source: assets service."""
    return success(_builder().assets(), "Asset report generated successfully")


@bp.route("/reports/threats", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def threat_report():
    """Generate Threat Report (total, by severity, by type, 5 most recently added).
    Source: threat intelligence service."""
    return success(_builder().threats(), "Threat report generated successfully")


@bp.route("/reports/vulnerabilities", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def vulnerability_report():
    """Generate Vulnerability Report (total, by severity, by status, critical vulnerabilities).
    Source: vulnerability management service."""
    return success(_builder().vulnerabilities(), "Vulnerability report generated successfully")


@bp.route("/reports/activity", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def activity_report():
    """Generate Activity Report (total activities, login attempts, failed logins, 5 most performed actions).
    Source: security audit logging service."""
    return success(_builder().activity(), "Activity report generated successfully")
