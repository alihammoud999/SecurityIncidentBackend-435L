"""Service 4: Threat Intelligence (developed by Karim Zarzour).

Stores threat indicators (malicious IPs, domains, file hashes, ...).
Duplicate (threat_type, threat_value) pairs are rejected (409); the database
also enforces this with a UNIQUE constraint. Values are validated and
normalized according to their type (IPs in standard form, domains and hashes
in lower case), so the same indicator written differently is still caught.

Sprint 2 enhancement: indicators can also be imported in bulk from an external
threat-intelligence feed (``POST /threats/feed/import``, see ``feed.py``).
"""

import sqlite3

from flask import Blueprint, request

from common.audit import log_event
from common.auth import author, require_roles
from common.constants import LogSeverity, Role, Severity, ThreatType
from common.errors import Conflict, NotFound, ServiceUnavailable, ValidationError
from common.responses import get_json_body, success
from common.validators import (clean_string, reject_unknown_fields, require_fields, validate_choice,
                               validate_threat_value)
from database import get_db, utc_now
from services.threats import feed
from services.threats.models import ThreatRepository
from services.threats.signature import DEVELOPER, sign_responses

bp = Blueprint("threats", __name__)
sign_responses(bp)
threats = ThreatRepository()

#: Fields that can be changed by Update Threat Information.
UPDATABLE_FIELDS = ("description", "severity_level", "source")
#: Query-string parameters accepted by Search Threat Indicators.
SEARCH_PARAMETERS = ("threat_type", "threat_value", "severity_level", "source")


def _clean_updatable_fields(data):
    """Validate the description / severity_level / source present in ``data``."""
    cleaned = {}
    if "description" in data:
        cleaned["description"] = clean_string(data["description"], "description", max_length=1000)
    if "severity_level" in data:
        cleaned["severity_level"] = validate_choice(data["severity_level"], "severity_level", Severity.ALL)
    if "source" in data:
        cleaned["source"] = clean_string(data["source"], "source", max_length=100)
    return cleaned


def _find_or_404(threat_id):
    threat = threats.find_by_id(threat_id)
    if threat is None:
        raise NotFound(f"Threat indicator with id {threat_id} not found")
    return threat


@bp.route("/threats", methods=["POST"])
@author(DEVELOPER)
@require_roles(Role.ADMIN)
def add_threat():
    """Add Threat Indicator.

    Request body: ``threat_type, threat_value, description, severity_level, source``.
    Responses: ``201`` created, ``400`` validation error, ``401``/``403`` not allowed,
    ``409`` an indicator with the same type and value already exists.
    """
    data = get_json_body()
    fields = ("threat_type", "threat_value", "description", "severity_level", "source")
    reject_unknown_fields(data, fields)
    require_fields(data, fields)

    threat_type = validate_choice(data["threat_type"], "threat_type", ThreatType.ALL)
    threat_value = validate_threat_value(threat_type, data["threat_value"])
    record = {"threat_type": threat_type, "threat_value": threat_value, **_clean_updatable_fields(data)}

    existing = threats.find_duplicate(threat_type, threat_value)
    if existing:
        raise Conflict(f"Threat indicator '{threat_value}' of type '{threat_type}' already exists "
                       f"(threat_id {existing['threat_id']})")
    try:
        threat = threats.insert({**record, "date_added": utc_now()}, commit=False)
    except sqlite3.IntegrityError:  # Same indicator inserted concurrently.
        raise Conflict(f"Threat indicator '{threat_value}' of type '{threat_type}' already exists")

    # Sprint 2 optimization: the threat and its audit record are saved in ONE commit
    # (profiling showed 2 commits per write were the largest cost of add/update/delete).
    log_event("THREAT_ADDED", f"Threat #{threat['threat_id']} added: {threat_type} '{threat_value}' "
                              f"(severity {threat['severity_level']})", commit=False)
    get_db().commit()
    return success(threat, "Threat indicator added successfully", 201)


@bp.route("/threats", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def get_all_threats():
    """Retrieve All Threat Indicators.

    Returns a list of threat records (type, value, description, severity, source, date added).
    """
    all_threats = threats.find_all()
    return success(all_threats, f"{len(all_threats)} threat indicator(s) found")


@bp.route("/threats/<int:threat_id>", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def get_threat(threat_id):
    """Retrieve Specific Threat Indicator.

    Responses: ``200`` the threat record, ``404`` no threat with this id.
    """
    return success(_find_or_404(threat_id), "Threat indicator found")


# The spec's per-endpoint list omits the Auditor here, but the Auditor role
# description says auditors "can search threat indicators", so it is allowed.
@bp.route("/threats/search", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def search_threats():
    """Search Threat Indicators.

    Query parameters (all optional, combined with AND):
    ``threat_type`` and ``severity_level`` (exact, validated),
    ``threat_value`` and ``source`` (case-insensitive partial match).
    Example: ``/threats/search?threat_type=Domain&severity_level=Critical``.
    Responses: ``200`` matching records (empty list if none), ``400`` unknown or invalid parameter.
    """
    reject_unknown_fields(request.args, SEARCH_PARAMETERS)
    exact, partial = {}, {}
    if "threat_type" in request.args:
        exact["threat_type"] = validate_choice(request.args["threat_type"], "threat_type", ThreatType.ALL)
    if "severity_level" in request.args:
        exact["severity_level"] = validate_choice(request.args["severity_level"], "severity_level", Severity.ALL)
    for field in ("threat_value", "source"):
        if field in request.args:
            partial[field] = clean_string(request.args[field], field)

    results = threats.search(exact=exact, partial=partial)
    message = f"{len(results)} threat indicator(s) matched" if results else "No threat indicators matched the search"
    return success(results, message)


@bp.route("/threats/<int:threat_id>", methods=["PUT"])
@author(DEVELOPER)
@require_roles(Role.ADMIN)
def update_threat(threat_id):
    """Update Threat Information.

    Request body (any of): ``description, severity_level, source``.
    ``threat_type`` and ``threat_value`` identify the indicator and cannot be changed.
    Responses: ``200`` updated, ``400`` validation error, ``403`` not allowed, ``404`` not found.
    """
    data = get_json_body()
    threat = _find_or_404(threat_id)
    if "threat_type" in data or "threat_value" in data:
        raise ValidationError("'threat_type' and 'threat_value' cannot be changed; "
                              "delete the indicator and add a new one instead")
    reject_unknown_fields(data, UPDATABLE_FIELDS)

    changes = _clean_updatable_fields(data)
    updated = threats.update(threat_id, changes, commit=False)
    changed = [field for field in changes if changes[field] != threat[field]]
    log_event("THREAT_UPDATED", f"Threat #{threat_id} ({threat['threat_type']} '{threat['threat_value']}') "
                                f"updated fields: {', '.join(changed) or 'none'}", commit=False)
    get_db().commit()
    return success(updated, "Threat information updated successfully")


@bp.route("/threats/feed", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.ANALYST)
def get_feed_settings():
    """Enhancement - Threat-Intelligence Feed: list the feeds that can be imported and the import limits."""
    return success(feed.feed_settings(), "Threat intelligence feed settings")


@bp.route("/threats/feed/import", methods=["POST"])
@author(DEVELOPER)
@require_roles(Role.ADMIN)
def import_threat_feed():
    """Enhancement - Import Threat Indicators from an External Feed (Security Administrator only).

    Optional JSON body: ``feed`` (default ``sample``, or ``remote`` when ``THREAT_FEED_URL`` is set),
    ``min_confidence`` (0-100, default 0) and ``dry_run`` (``true`` previews without saving).
    Responses: ``201`` indicators imported, ``200`` nothing new or dry run, ``400`` invalid body,
    ``401``/``403`` not allowed, ``404`` unknown feed, ``502`` malformed feed, ``503`` feed unreachable.
    """
    data = request.get_json(silent=True)
    if data is None and request.get_data():
        raise ValidationError("Request body must be valid JSON")
    data = data if data is not None else {}
    if not isinstance(data, dict):
        raise ValidationError("Request body must be a JSON object")
    reject_unknown_fields(data, ("feed", "min_confidence", "dry_run"))

    name = feed.validate_feed_name(data.get("feed", feed.default_feed()))
    min_confidence = data.get("min_confidence", 0)
    if isinstance(min_confidence, bool) or not isinstance(min_confidence, int) or not 0 <= min_confidence <= 100:
        raise ValidationError("'min_confidence' must be an integer from 0 to 100")
    dry_run = data.get("dry_run", False)
    if not isinstance(dry_run, bool):
        raise ValidationError("'dry_run' must be true or false")

    try:
        summary = feed.import_feed(name, min_confidence=min_confidence, dry_run=dry_run)
    except (ServiceUnavailable, feed.BadGateway) as error:
        feed.record_failure(name, error)
        raise
    if dry_run:
        return success(summary, f"Dry run: {summary['would_import']} new indicator(s) would be imported "
                                f"from the '{name}' feed")
    status = 201 if summary["imported"] else 200
    return success(summary, f"{summary['imported']} indicator(s) imported from the '{name}' feed "
                            f"({summary['duplicates']} duplicate(s), {summary['rejected']} rejected)", status)


@bp.route("/threats/<int:threat_id>", methods=["DELETE"])
@author(DEVELOPER)
@require_roles(Role.ADMIN)
def delete_threat(threat_id):
    """Delete Threat Indicator (Security Administrator only).

    Responses: ``200`` deleted (the deleted record is returned), ``403`` not allowed, ``404`` not found.
    """
    threat = _find_or_404(threat_id)
    threats.delete(threat_id, commit=False)
    log_event("THREAT_DELETED", f"Threat #{threat_id} deleted: {threat['threat_type']} '{threat['threat_value']}'",
              severity=LogSeverity.WARNING, commit=False)
    get_db().commit()
    return success(threat, f"Threat indicator {threat_id} deleted successfully")
