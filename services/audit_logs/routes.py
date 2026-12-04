"""Service 5: Security Audit Logging (developed by Karim Zarzour).

Records and exposes security activity. Login, failed login, user creation,
permission violations and every data modification are already logged
automatically by ``common/audit.py``; this service exposes those records and
lets administrators add records manually.

Audit logs are never modified after creation: there is no update API (PUT and
PATCH are answered with 405 and the attempt is itself logged), and the
``logs_are_immutable`` trigger in ``schema.sql`` blocks UPDATE statements.
"""

import os
import re
from datetime import datetime, timezone

from flask import Blueprint, g, request

from common.audit import log_event
from common.auth import author, login_required, require_roles
from common.constants import LogSeverity, Role
from common.errors import APIError, NotFound, ValidationError
from common.responses import get_json_body, success
from common.validators import (clean_string, reject_unknown_fields, require_fields, validate_choice,
                               validate_date, validate_positive_int)
from database import create_indexes_on_start, utc_now
from services import SERVICE_NAMES
from services.audit_logs.models import LogRepository
from services.threats.signature import DEVELOPER, sign_responses
from services.users.models import UserRepository

bp = Blueprint("audit_logs", __name__)
sign_responses(bp)
# Sprint 2 optimization: indexes for the log searches (see indexes.sql).
create_indexes_on_start(bp, os.path.join(os.path.dirname(os.path.abspath(__file__)), "indexes.sql"))
logs = LogRepository()
users = UserRepository()

#: Actions look like ``LOGIN_FAILED`` or ``DATA_MODIFICATION:threats.add_threat``.
ACTION_PATTERN = re.compile(r"^[A-Z][A-Z0-9_.:-]{1,99}$")
#: Query-string parameters accepted by Search Logs.
SEARCH_PARAMETERS = ("user_id", "username", "date", "date_from", "date_to", "action", "severity_level",
                     "related_service")


def _service_names():
    """Names of the system's 9 services (the values automatic logs use in ``related_service``).

    Not ``current_app.blueprints``: since Sprint 2 each service runs in its own container,
    where only this service's blueprint is loaded, but logs come from all 9 services.
    """
    return SERVICE_NAMES


def _find_user_or_404(user_id):
    user = users.find_by_id(user_id)
    if user is None:
        raise NotFound(f"User with id {user_id} not found")
    return user


def _find_log_or_404(log_id):
    log = logs.find_by_id(log_id)
    if log is None:
        raise NotFound(f"Audit log with id {log_id} not found")
    return log


def _timestamp_bound(value, field, end_of_day=False):
    """Turn a date (``2026-10-20``) or date-time into a UTC timestamp comparable with stored logs.

    A plain date means the start of that day, or its last second if ``end_of_day``.
    Date-times without a timezone are taken as UTC.
    """
    value = validate_date(value, field)
    parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if "T" not in value and ":" not in value:
        parsed = parsed.replace(hour=23, minute=59, second=59) if end_of_day else parsed
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _user_id_parameter(value):
    if not value.isdigit() or int(value) <= 0:
        raise ValidationError("'user_id' must be a positive integer")
    return int(value)


@bp.route("/logs", methods=["POST"])
@author(DEVELOPER)
@require_roles(Role.ADMIN)
def create_log():
    """Create Log Record.

    Request body: ``user_id, action, description, severity_level, related_service``.
    ``user_id`` must be an existing user (their username is saved with the log, so it
    survives if the user is later deleted); ``related_service`` must be one of the
    system's services. The timestamp is set by the server.
    Responses: ``201`` created, ``400`` validation error, ``403`` not allowed, ``404`` user not found.
    """
    data = get_json_body()
    fields = ("user_id", "action", "description", "severity_level", "related_service")
    reject_unknown_fields(data, fields)
    require_fields(data, fields)

    user = _find_user_or_404(validate_positive_int(data["user_id"], "user_id"))
    action = clean_string(data["action"], "action", max_length=100).upper()
    if not ACTION_PATTERN.match(action):
        raise ValidationError("'action' must start with a letter and contain only letters, digits, "
                              "'_', '.', ':' or '-' (no spaces), e.g. MANUAL_REVIEW")

    log = logs.insert({
        "user_id": user["user_id"],
        "username": user["username"],
        "action": action,
        "description": clean_string(data["description"], "description", max_length=1000),
        "timestamp": utc_now(),
        "severity_level": validate_choice(data["severity_level"], "severity_level", LogSeverity.ALL),
        "related_service": validate_choice(data["related_service"], "related_service", _service_names()),
    })
    g.audit_logged = True  # This record is the log; no extra automatic entry needed.
    return success(log, "Log record created successfully", 201)


@bp.route("/logs", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def get_all_logs():
    """Retrieve All Logs.

    Returns every audit record, oldest first: who (``user_id``, ``username``), what
    (``action``, ``description``), when (``timestamp``), how serious (``severity_level``)
    and where (``related_service``).
    """
    all_logs = logs.find_all()
    return success(all_logs, f"{len(all_logs)} log record(s) found")


@bp.route("/logs/<int:log_id>", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR, Role.ANALYST)
def get_log(log_id):
    """Retrieve Specific Log.

    Responses: ``200`` the log record, ``404`` no log with this id.
    """
    return success(_find_log_or_404(log_id), "Log record found")


@bp.route("/logs/search", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR, Role.ANALYST)
def search_logs():
    """Search Logs.

    Query parameters (all optional, combined with AND):
    ``user_id`` and ``username`` (exact), ``action`` (case-insensitive partial match,
    so ``LOGIN`` finds ``LOGIN_SUCCESS`` and ``LOGIN_FAILED``), ``severity_level`` and
    ``related_service`` (exact, validated), ``date`` (one whole day, ``2026-10-20``) or a
    range with ``date_from`` / ``date_to``.
    Responses: ``200`` matching records (empty list if none), ``400`` unknown or invalid parameter.
    """
    args = request.args
    reject_unknown_fields(args, SEARCH_PARAMETERS)
    exact, partial = {}, {}
    if "user_id" in args:
        exact["user_id"] = _user_id_parameter(args["user_id"])
    if "username" in args:
        exact["username"] = clean_string(args["username"], "username", max_length=30)
    if "action" in args:
        partial["action"] = clean_string(args["action"], "action", max_length=100)
    if "severity_level" in args:
        exact["severity_level"] = validate_choice(args["severity_level"], "severity_level", LogSeverity.ALL)
    if "related_service" in args:
        exact["related_service"] = validate_choice(args["related_service"], "related_service", _service_names())

    if "date" in args and ("date_from" in args or "date_to" in args):
        raise ValidationError("Use either 'date' or 'date_from'/'date_to', not both")
    date_from = date_to = None
    if "date" in args:
        date_from = _timestamp_bound(args["date"], "date")
        date_to = _timestamp_bound(args["date"], "date", end_of_day=True)
    if "date_from" in args:
        date_from = _timestamp_bound(args["date_from"], "date_from")
    if "date_to" in args:
        date_to = _timestamp_bound(args["date_to"], "date_to", end_of_day=True)
    if date_from and date_to and date_from > date_to:
        raise ValidationError("'date_from' must be before 'date_to'")

    results = logs.search(exact=exact, partial=partial, date_from=date_from, date_to=date_to,
                          date_column="timestamp")
    message = f"{len(results)} log record(s) matched" if results else "No log records matched the search"
    return success(results, message)


@bp.route("/logs/<int:log_id>", methods=["DELETE"])
@author(DEVELOPER)
@require_roles(Role.ADMIN)
def delete_log(log_id):
    """Delete Logs (Security Administrator only).

    The deletion itself is recorded as a new ``LOG_DELETED`` entry with the
    deleted record's details, so removing a log never goes unnoticed.
    Responses: ``200`` deleted (the deleted record is returned), ``403`` not allowed, ``404`` not found.
    """
    log = _find_log_or_404(log_id)
    logs.delete(log_id)
    log_event("LOG_DELETED", f"Audit log #{log_id} deleted (action '{log['action']}', "
                             f"user '{log['username']}', recorded {log['timestamp']})",
              severity=LogSeverity.WARNING)
    return success(log, f"Log record {log_id} deleted successfully")


@bp.route("/logs/<int:log_id>", methods=["PUT", "PATCH"])
@author(DEVELOPER)
@login_required
def modify_log_blocked(log_id):
    """Audit logs cannot be modified: always answers ``405`` and records the attempt."""
    log_event("LOG_MODIFICATION_BLOCKED", f"Attempt to modify audit log #{log_id} was blocked",
              severity=LogSeverity.WARNING)
    raise APIError("Audit logs cannot be modified after creation", 405)


@bp.route("/logs/user/<int:user_id>", methods=["GET"])
@author(DEVELOPER)
@require_roles(Role.ADMIN, Role.AUDITOR)
def get_logs_by_user(user_id):
    """Retrieve Logs By User.

    Returns every log whose ``user_id`` matches, oldest first.
    Responses: ``200`` the user's logs (an empty list if they have none),
    ``404`` no user with this id.
    """
    user = _find_user_or_404(user_id)
    user_logs = logs.find_by_user(user_id)
    message = (f"{len(user_logs)} log record(s) found for user '{user['username']}'" if user_logs
               else f"No log records found for user '{user['username']}'")
    return success(user_logs, message)
