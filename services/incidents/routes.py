"""Service 3: Incident Management.

Manages incidents through their lifecycle:
Open -> Under Investigation -> Mitigated -> Resolved -> Closed
Each status can only move to the next one; anything else is rejected.
"""

from flask import Blueprint, current_app

from common.audit import log_event
from common.auth import author, current_user, deny, require_roles
from common.constants import (AccountStatus, IncidentCategory, IncidentStatus, LogSeverity, NotificationType,
                              Role, Severity)
from common.errors import APIError, NotFound, ValidationError
from common.responses import get_json_body, success
from common.service_client import ServiceClient
from common.validators import (clean_string, reject_unknown_fields, require_fields, validate_choice,
                               validate_positive_int, validate_transition)
from database import create_indexes_on_start, get_db, utc_now
from services.assets.models import AssetRepository
from services.incidents.circuit_breaker import OPEN, breaker_for, setting
from services.incidents.models import INDEXES_FILE, IncidentRepository, InvestigationNoteRepository
from services.users.models import UserRepository

bp = Blueprint("incidents", __name__)
incidents = IncidentRepository()
notes = InvestigationNoteRepository()
assets = AssetRepository()
users = UserRepository()
create_indexes_on_start(bp, INDEXES_FILE)


def _get_incident_or_404(incident_id):
    incident = incidents.find_by_id(incident_id)
    if incident is None:
        raise NotFound(f"Incident with id {incident_id} not found")
    return incident


def _ensure_incident_access(incident):
    """Analysts may only work on incidents assigned to them; employees may only
    see incidents they reported. Admins and auditors are not restricted here."""
    user = current_user()
    if user["role"] == Role.ANALYST and incident["assigned_analyst_id"] != user["user_id"]:
        deny("Analysts can only access incidents assigned to them")
    if user["role"] == Role.EMPLOYEE and incident["reporter_id"] != user["user_id"]:
        deny("You can only view incidents you reported")


def _record_circuit_change(old_state, new_state, breaker):
    """Write every state change of a circuit breaker to the audit logs and the service log."""
    description = f"Circuit to the {breaker.service} service changed from '{old_state}' to '{new_state}'"
    if new_state == OPEN:
        description += (f" after {breaker.failures} failed call(s); calls are skipped for "
                        f"{breaker.reset_seconds:g} s")
    current_app.logger.warning(description)
    log_event(f"CIRCUIT_{new_state.upper().replace('-', '_')}", description,
              severity=LogSeverity.WARNING if new_state == OPEN else LogSeverity.INFO)


def notification_breaker():
    """The circuit breaker of this service process's calls to the Notification service."""
    return breaker_for(current_app._get_current_object(), "Notification", on_change=_record_circuit_change)


def _notify_assigned_analyst(incident, analyst):
    """Ask the Notification service to alert the analyst (service-to-service API call).

    The call goes through a circuit breaker (``circuit_breaker.py``): when the
    Notification service keeps failing, it is not called for a while and the
    assignment answers at once instead of waiting for the network timeout.
    The assignment itself never fails because of the notification.

    :return: ``"sent"`` or the reason it was not sent
    :rtype: str
    """
    client = ServiceClient()
    client.timeout = setting("NOTIFICATION_TIMEOUT_SECONDS")
    try:
        notification_breaker().call(client.post, "/notifications", json={
            "user_id": analyst["user_id"],
            "title": f"Incident #{incident['incident_id']} assigned to you",
            "message": f"You have been assigned incident #{incident['incident_id']} "
                       f"'{incident['title']}' (severity: {incident['severity']}).",
            "notification_type": NotificationType.INCIDENT_ASSIGNMENT,
            "severity_level": incident["severity"],
        })
        return "sent"
    except APIError as error:
        current_app.logger.warning("Assignment notification not sent: %s", error.message)
        return f"not sent: {error.message}"


@bp.route("/incidents", methods=["POST"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN, Role.EMPLOYEE)
def create_incident():
    """Create Incident.

    Request body: ``title, description, category, severity, asset_id``.
    The reporter is the logged-in user; the incident starts with status ``Open``.
    Responses: ``201`` created, ``400`` validation error, ``403`` role not allowed.
    """
    data = get_json_body()
    fields = ("title", "description", "category", "severity", "asset_id")
    reject_unknown_fields(data, fields)
    require_fields(data, fields)

    asset_id = validate_positive_int(data["asset_id"], "asset_id")
    if assets.find_by_id(asset_id) is None:
        raise ValidationError(f"asset_id {asset_id} does not match any asset")

    incident = incidents.insert({
        "title": clean_string(data["title"], "title", max_length=200),
        "description": clean_string(data["description"], "description", max_length=5000),
        "category": validate_choice(data["category"], "category", IncidentCategory.ALL),
        "severity": validate_choice(data["severity"], "severity", Severity.ALL),
        "reporter_id": current_user()["user_id"],
        "asset_id": asset_id,
        "status": IncidentStatus.OPEN,
        "creation_date": utc_now(),
    }, commit=False)
    log_event("INCIDENT_CREATED", f"Incident #{incident['incident_id']} '{incident['title']}' reported "
                                  f"(severity {incident['severity']}, asset #{asset_id})", commit=False)
    get_db().commit()                     # the incident and its audit record are saved together
    return success(incidents.find_with_notes(incident["incident_id"]), "Incident created successfully", 201)


@bp.route("/incidents", methods=["GET"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN, Role.AUDITOR)
def get_all_incidents():
    """Retrieve All Incidents, with status, reporter, assigned analyst and affected asset."""
    all_incidents = incidents.find_all_with_names()
    return success(all_incidents, f"{len(all_incidents)} incident(s) found")


@bp.route("/incidents/<int:incident_id>", methods=["GET"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN, Role.ANALYST, Role.EMPLOYEE, Role.AUDITOR)
def get_incident(incident_id):
    """Retrieve Specific Incident, including its investigation notes.

    Analysts: only incidents assigned to them. Employees: only incidents they reported.
    Responses: ``200`` found, ``403`` not their incident, ``404`` not found.
    """
    incident = incidents.find_with_notes(incident_id)          # one lookup, with the names and notes
    if incident is None:
        raise NotFound(f"Incident with id {incident_id} not found")
    _ensure_incident_access(incident)
    return success(incident)


@bp.route("/incidents/<int:incident_id>/assign", methods=["PUT"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN)
def assign_incident(incident_id):
    """Assign Incident to Analyst (Security Administrator only).

    Request body: ``analyst_id``. The user must exist, be active and have the
    ``analyst`` role; closed incidents cannot be assigned. The assignment is
    recorded in the audit logs and the analyst is notified through the
    Notification service.
    Responses: ``200`` assigned, ``400`` validation error, ``403`` not admin, ``404`` incident/user not found.
    """
    data = get_json_body()
    reject_unknown_fields(data, ("analyst_id",))
    require_fields(data, ("analyst_id",))
    analyst_id = validate_positive_int(data["analyst_id"], "analyst_id")

    incident = _get_incident_or_404(incident_id)
    if incident["status"] == IncidentStatus.CLOSED:
        raise ValidationError("A closed incident cannot be assigned")
    analyst = users.find_by_id(analyst_id)
    if analyst is None:
        raise NotFound(f"User with id {analyst_id} not found")
    if analyst["role"] != Role.ANALYST:
        raise ValidationError(f"User '{analyst['username']}' is not a Security Analyst")
    if analyst["account_status"] != AccountStatus.ACTIVE:
        raise ValidationError(f"Analyst '{analyst['username']}' account is {analyst['account_status'].lower()}")

    incidents.update(incident_id, {"assigned_analyst_id": analyst_id}, commit=False)
    log_event("INCIDENT_ASSIGNED", f"Incident #{incident_id} assigned to analyst '{analyst['username']}' "
                                   f"(id {analyst_id})", commit=False)
    get_db().commit()
    # Only after the commit: the network call never holds the database lock, and nobody is
    # notified about an assignment that was not saved.
    notification = _notify_assigned_analyst(incident, analyst)
    return success({"incident": incidents.find_with_notes(incident_id), "notification": notification},
                   f"Incident assigned to '{analyst['username']}'")


@bp.route("/incidents/circuit-breaker", methods=["GET"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN, Role.AUDITOR)
def get_circuit_breaker():
    """State of the circuit breaker on the calls to the Notification service (monitoring).

    ``state`` is ``closed`` (normal), ``open`` (calls skipped for ``retry_after_seconds``)
    or ``half-open`` (one trial call allowed).
    """
    return success(notification_breaker().status())


@bp.route("/incidents/<int:incident_id>/status", methods=["PUT"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN, Role.ANALYST)
def update_incident_status(incident_id):
    """Update Incident Status.

    Request body: ``status``, which must be the next status in the lifecycle
    Open -> Under Investigation -> Mitigated -> Resolved -> Closed.
    Moving to ``Resolved`` sets the resolution date. Analysts can only update
    incidents assigned to them.
    Responses: ``200`` updated, ``400`` invalid transition, ``403`` not allowed, ``404`` not found.
    """
    data = get_json_body()
    reject_unknown_fields(data, ("status",))
    require_fields(data, ("status",))

    incident = _get_incident_or_404(incident_id)
    _ensure_incident_access(incident)
    new_status = validate_transition(incident["status"], data["status"], IncidentStatus.LIFECYCLE)

    changes = {"status": new_status}
    if new_status == IncidentStatus.RESOLVED:
        changes["resolution_date"] = utc_now()
    incidents.update(incident_id, changes, commit=False)
    log_event("INCIDENT_STATUS_CHANGED",
              f"Incident #{incident_id} status changed from '{incident['status']}' to '{new_status}'",
              commit=False)
    get_db().commit()
    return success(incidents.find_with_notes(incident_id), f"Incident status updated to '{new_status}'")


@bp.route("/incidents/<int:incident_id>/notes", methods=["POST"])
@author("Ali Hammoud")
@require_roles(Role.ADMIN, Role.ANALYST)
def add_investigation_note(incident_id):
    """Add Investigation Notes.

    Request body: ``note_content``. The note is linked to the incident and to the
    logged-in user. Analysts can only add notes to incidents assigned to them;
    closed incidents cannot receive notes.
    Responses: ``201`` added, ``400`` validation error, ``403`` not allowed, ``404`` not found.
    """
    data = get_json_body()
    reject_unknown_fields(data, ("note_content",))
    require_fields(data, ("note_content",))
    content = clean_string(data["note_content"], "note_content", max_length=5000)

    incident = _get_incident_or_404(incident_id)
    _ensure_incident_access(incident)
    if incident["status"] == IncidentStatus.CLOSED:
        raise ValidationError("Notes cannot be added to a closed incident")

    note = notes.insert({
        "incident_id": incident_id,
        "analyst_id": current_user()["user_id"],
        "note_content": content,
        "creation_timestamp": utc_now(),
    }, commit=False)
    log_event("INVESTIGATION_NOTE_ADDED", f"Note #{note['note_id']} added to incident #{incident_id}", commit=False)
    get_db().commit()
    return success(note, "Investigation note added successfully", 201)
