"""Service 7: Vulnerability Management.

Tracks vulnerabilities on assets through their lifecycle:
Open -> Under Investigation -> In Progress -> Resolved -> Closed
(enforced with ``validate_transition(current, new, VulnerabilityStatus.LIFECYCLE)``).

The severity level must agree with the CVSS score, using the CVSS v3.1 rating bands:
0.0-3.9 Low, 4.0-6.9 Medium, 7.0-8.9 High, 9.0-10.0 Critical.

High and Critical vulnerabilities automatically send a ``Vulnerability Alert`` to the
affected asset's owner through the Notification service API (``POST /notifications``).

Sprint 2: the service runs in its own container. The Notification service is found
through the ``NOTIFICATIONS_URL`` environment variable (e.g. ``http://notifications:5008``),
a database that cannot be used returns ``503``, and ``GET /vulnerabilities/fault-demo``
returns a safe ``500`` when ``ENABLE_FAULT_DEMO=1`` (for the status-code demo).
"""

import os
import sqlite3

from flask import Blueprint, current_app, jsonify, request

from common.audit import log_event
from common.auth import author, require_roles
from common.constants import LogSeverity, NotificationType, Role, Severity, VulnerabilityStatus
from common.errors import APIError, Conflict, NotFound, ValidationError
from common.responses import get_json_body, success
from common.service_client import ServiceClient
from common.validators import (clean_string, reject_unknown_fields, require_fields, validate_choice,
                               validate_cve, validate_cvss, validate_date, validate_positive_int,
                               validate_transition)
from database import get_db, utc_now
from services.assets.models import AssetRepository
from services.vulnerabilities.models import VulnerabilityRepository

bp = Blueprint("vulnerabilities", __name__)
vulnerabilities = VulnerabilityRepository()
assets = AssetRepository()

#: Statuses in which a vulnerability can have a resolution date.
RESOLVED_STATUSES = (VulnerabilityStatus.RESOLVED, VulnerabilityStatus.CLOSED)
#: Severities that trigger an automatic Vulnerability Alert notification.
ALERT_SEVERITIES = (Severity.HIGH, Severity.CRITICAL)
SEARCH_FILTERS = ("cve_identifier", "severity_level", "affected_asset_id", "status", "title")


def notifications_client():
    """Client for the Notification service (its own container in Sprint 2)."""
    url = os.environ.get("NOTIFICATIONS_URL")
    return ServiceClient(base_url=url) if url else ServiceClient()


@bp.errorhandler(sqlite3.OperationalError)
def database_unavailable(error):
    """The database is locked, read-only or missing: answer 503 without internal details."""
    current_app.logger.error("Database unavailable: %s", error)
    return jsonify({"status": "error",
                    "message": "The vulnerability database is temporarily unavailable. Try again later"}), 503


def severity_for_cvss(score):
    """Return the CVSS v3.1 qualitative severity for a score (0.0 is treated as Low)."""
    if score >= 9.0:
        return Severity.CRITICAL
    if score >= 7.0:
        return Severity.HIGH
    if score >= 4.0:
        return Severity.MEDIUM
    return Severity.LOW


def check_severity_matches_cvss(severity, score):
    """Reject a severity level that contradicts the CVSS score."""
    expected = severity_for_cvss(score)
    if severity != expected:
        raise ValidationError(f"severity_level '{severity}' does not match cvss_score {score} "
                              f"(a score of {score} is '{expected}')")


def send_vulnerability_alert(vulnerability, asset):
    """Notify the asset owner of a High/Critical vulnerability through the Notification service.

    Best effort: if the Notification service fails, the failure is logged and the
    vulnerability is still created.

    :return: The created notification, or ``None`` if no alert was sent
    """
    if vulnerability["severity_level"] not in ALERT_SEVERITIES or not asset["owner_id"]:
        return None
    try:
        return notifications_client().post("/notifications", json={
            "user_id": asset["owner_id"],
            "title": f"{vulnerability['severity_level']} vulnerability on {asset['asset_name']}",
            "message": f"{vulnerability['cve_identifier']} ({vulnerability['title']}, CVSS "
                       f"{vulnerability['cvss_score']}) was found on your asset '{asset['asset_name']}'.",
            "notification_type": NotificationType.VULNERABILITY_ALERT,
            "severity_level": vulnerability["severity_level"],
        })
    except APIError as error:
        log_event("NOTIFICATION_FAILED", f"Vulnerability Alert for vulnerability "
                                         f"{vulnerability['vulnerability_id']} not sent: {error.message}",
                  severity=LogSeverity.ERROR)
        return None


def find_vulnerability_or_404(vulnerability_id):
    vulnerability = vulnerabilities.find_by_id(vulnerability_id)
    if vulnerability is None:
        raise NotFound(f"Vulnerability with id {vulnerability_id} not found")
    return vulnerability


@bp.route("/vulnerabilities", methods=["POST"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN)
def add_vulnerability():
    """Add New Vulnerability.

    Request body: ``title, description, cve_identifier, cvss_score, severity_level,
    affected_asset_id, discovery_source``. New vulnerabilities always start as ``Open``.
    Responses: ``201`` created, ``400`` validation error, ``403`` not admin,
    ``404`` asset not found, ``409`` CVE already recorded for this asset.
    """
    data = get_json_body()
    fields = ("title", "description", "cve_identifier", "cvss_score", "severity_level",
              "affected_asset_id", "discovery_source")
    reject_unknown_fields(data, fields)
    require_fields(data, fields)

    title = clean_string(data["title"], "title", max_length=200)
    description = clean_string(data["description"], "description", max_length=2000)
    cve = validate_cve(data["cve_identifier"])
    cvss = validate_cvss(data["cvss_score"])
    severity = validate_choice(data["severity_level"], "severity_level", Severity.ALL)
    check_severity_matches_cvss(severity, cvss)
    asset_id = validate_positive_int(data["affected_asset_id"], "affected_asset_id")
    source = clean_string(data["discovery_source"], "discovery_source", max_length=100)

    asset = assets.find_by_id(asset_id)
    if asset is None:
        raise NotFound(f"Asset with id {asset_id} not found")
    if vulnerabilities.find_one_where(cve_identifier=cve, affected_asset_id=asset_id):
        raise Conflict(f"{cve} is already recorded for asset {asset_id}")

    vulnerability = vulnerabilities.add({
        "title": title,
        "description": description,
        "cve_identifier": cve,
        "cvss_score": cvss,
        "severity_level": severity,
        "affected_asset_id": asset_id,
        "discovery_source": source,
        "status": VulnerabilityStatus.OPEN,
        "creation_date": utc_now(),
    })
    log_event("VULNERABILITY_CREATED", f"{cve} ({severity}, CVSS {cvss}) added on asset {asset_id}",
              severity=LogSeverity.WARNING if severity == Severity.CRITICAL else LogSeverity.INFO)
    get_db().commit()   # one commit for the record and its audit entry, before calling another service
    message = "Vulnerability created successfully"
    alert = send_vulnerability_alert(vulnerability, asset)
    if alert:
        message += (f". Vulnerability Alert (notification {alert['notification_id']}) "
                    f"sent to the asset owner (user {alert['user_id']})")
    return success(vulnerability, message, 201)


@bp.route("/vulnerabilities", methods=["GET"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def get_all_vulnerabilities():
    """Retrieve All Vulnerabilities (with severity level, affected asset and current status)."""
    records = vulnerabilities.find_all()
    return success(records, f"{len(records)} vulnerability(ies) found")


@bp.route("/vulnerabilities/<int:vulnerability_id>", methods=["GET"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def get_vulnerability(vulnerability_id):
    """Retrieve Specific Vulnerability.

    Responses: ``200`` found, ``404`` not found.
    """
    return success(find_vulnerability_or_404(vulnerability_id))


@bp.route("/vulnerabilities/<int:vulnerability_id>", methods=["PUT"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.ANALYST)
def update_vulnerability(vulnerability_id):
    """Update Vulnerability Information.

    Request body (any of): ``description, severity_level, status, cvss_score, resolution_date``.
    ``status`` may only move to the next step of the lifecycle. Moving to ``Resolved``
    sets ``resolution_date`` to now unless one is given; a resolution date is only
    accepted for ``Resolved``/``Closed`` vulnerabilities.
    Responses: ``200`` updated, ``400`` validation error, ``403`` not allowed, ``404`` not found.
    """
    vulnerability = find_vulnerability_or_404(vulnerability_id)
    data = get_json_body()
    reject_unknown_fields(data, ("description", "severity_level", "status", "cvss_score", "resolution_date"))

    changes = {}
    if "description" in data:
        changes["description"] = clean_string(data["description"], "description", max_length=2000)
    if "severity_level" in data:
        changes["severity_level"] = validate_choice(data["severity_level"], "severity_level", Severity.ALL)
    if "cvss_score" in data:
        changes["cvss_score"] = validate_cvss(data["cvss_score"])
    if "status" in data:
        changes["status"] = validate_transition(vulnerability["status"], data["status"],
                                                VulnerabilityStatus.LIFECYCLE)
    if "resolution_date" in data:
        changes["resolution_date"] = validate_date(data["resolution_date"], "resolution_date")

    new_status = changes.get("status", vulnerability["status"])
    if "resolution_date" in changes and new_status not in RESOLVED_STATUSES:
        raise ValidationError(f"resolution_date can only be set when the status is "
                              f"'{VulnerabilityStatus.RESOLVED}' or '{VulnerabilityStatus.CLOSED}'")
    if new_status == VulnerabilityStatus.RESOLVED and not vulnerability["resolution_date"]:
        changes.setdefault("resolution_date", utc_now())
    check_severity_matches_cvss(changes.get("severity_level", vulnerability["severity_level"]),
                                changes.get("cvss_score", vulnerability["cvss_score"]))

    updated = vulnerabilities.change(vulnerability_id, changes)
    description = f"Vulnerability {vulnerability_id} updated fields: {', '.join(changes)}"
    if "status" in changes:
        description += f" (status '{vulnerability['status']}' -> '{updated['status']}')"
    log_event("VULNERABILITY_UPDATED", description)
    get_db().commit()
    return success(updated, "Vulnerability updated successfully")


@bp.route("/vulnerabilities/search", methods=["GET"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def search_vulnerabilities():
    """Search Vulnerabilities.

    Query parameters (combine any, all must match): ``cve_identifier`` (partial, e.g. ``CVE-2024``),
    ``severity_level``, ``affected_asset_id``, ``status``, ``title`` (partial).
    Example: ``/vulnerabilities/search?severity_level=Critical&status=Open``.
    Responses: ``200`` with the matching list (may be empty), ``400`` invalid filter.
    """
    reject_unknown_fields(request.args, SEARCH_FILTERS)
    exact, partial = {}, {}
    if "cve_identifier" in request.args:
        partial["cve_identifier"] = clean_string(request.args["cve_identifier"], "cve_identifier",
                                                 max_length=30).upper()
    if "title" in request.args:
        partial["title"] = clean_string(request.args["title"], "title", max_length=200)
    if "severity_level" in request.args:
        exact["severity_level"] = validate_choice(request.args["severity_level"], "severity_level", Severity.ALL)
    if "status" in request.args:
        exact["status"] = validate_choice(request.args["status"], "status", VulnerabilityStatus.LIFECYCLE)
    if "affected_asset_id" in request.args:
        asset_id = request.args["affected_asset_id"]
        if not asset_id.isdigit() or int(asset_id) == 0:
            raise ValidationError("'affected_asset_id' must be a positive integer")
        exact["affected_asset_id"] = int(asset_id)

    results = vulnerabilities.search(exact=exact, partial=partial)
    return success(results, f"{len(results)} vulnerability(ies) found")


@bp.route("/vulnerabilities/<int:vulnerability_id>", methods=["DELETE"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN)
def delete_vulnerability(vulnerability_id):
    """Delete Vulnerability (Security Administrator only).

    Responses: ``200`` deleted, ``403`` not admin, ``404`` not found.
    """
    vulnerability = find_vulnerability_or_404(vulnerability_id)
    vulnerabilities.delete(vulnerability_id)
    log_event("VULNERABILITY_DELETED",
              f"Vulnerability {vulnerability_id} ({vulnerability['cve_identifier']}) deleted",
              severity=LogSeverity.WARNING)
    return success(message=f"Vulnerability {vulnerability_id} deleted successfully")


@bp.route("/vulnerabilities/fault-demo", methods=["GET"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN)
def vulnerability_fault_demo():
    """Simulate an unexpected server error (only when ``ENABLE_FAULT_DEMO=1``).

    Used to show that a ``500`` response hides the stack trace. Disabled by default,
    in which case the route answers ``404``.
    """
    if os.environ.get("ENABLE_FAULT_DEMO") != "1":
        raise NotFound("Fault demo is disabled")
    raise RuntimeError("Simulated failure inside the Vulnerability service (fault demo)")
