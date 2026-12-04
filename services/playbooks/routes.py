"""Service 9: Security Playbook and Response Automation.

Manages incident response playbooks and their ordered response actions.

Rules:

* Steps are numbered 1, 2, 3, ... in order: a new action must take the next step number
  (duplicates are rejected with 409, gaps with 400).
* Action status lifecycle: Pending -> In Progress -> Completed
  (enforced with ``validate_transition(current, new, ActionStatus.LIFECYCLE)``).
* A step can only start once every earlier step is Completed, so the order is followed.
* Actions are assigned to security analysts or administrators. Starting an unassigned
  action assigns it to the user who starts it; analysts cannot update actions assigned to someone else.
* Completed actions are locked (their completion date and assignee are kept as history),
  and every change is recorded in the audit logs.

Sprint 2:

* Enhancement "Incomplete Workflow Alerts": ``POST /playbooks/workflow-alerts`` alerts the owners
  of steps that have stalled, through the Notification service; see ``workflow_alerts.py``.
* Enhancement "Security Response Recommendation": ``GET /playbooks/recommendations`` and
  ``GET /playbooks/recommendations/incident/<id>`` rank playbooks for an incident; see
  ``recommendations.py``.
* A database that cannot be used returns ``503``; ``GET /playbooks/fault-demo`` returns a safe
  ``500`` when ``ENABLE_FAULT_DEMO=1`` (status-code demo).
"""

import os
import sqlite3

from flask import Blueprint, current_app, jsonify, request

from common.audit import log_event
from common.auth import author, current_user, deny, require_roles
from common.constants import ActionStatus, LogSeverity, Role, Severity
from common.errors import Conflict, NotFound, ServiceUnavailable, ValidationError
from common.responses import get_json_body, success
from common.validators import (clean_string, reject_unknown_fields, require_fields, validate_choice, validate_date,
                               validate_positive_int, validate_transition)
from database import get_db, utc_now
from services.playbooks import recommendations, workflow_alerts
from services.playbooks.models import PlaybookRepository, ResponseActionRepository
from services.users.models import UserRepository

bp = Blueprint("playbooks", __name__)
playbooks = PlaybookRepository()
actions = ResponseActionRepository()
users = UserRepository()

#: Roles that can be assigned response actions.
RESPONDER_ROLES = (Role.ADMIN, Role.ANALYST)
MAX_INITIAL_ACTIONS = 50


@bp.errorhandler(sqlite3.OperationalError)
def database_unavailable(error):
    """The database is locked, read-only or missing: answer 503 without internal details."""
    current_app.logger.error("Database unavailable: %s", error)
    return jsonify({"status": "error",
                    "message": "The playbook database is temporarily unavailable. Try again later"}), 503


def find_playbook_or_404(playbook_id):
    playbook = playbooks.find_by_id(playbook_id)
    if playbook is None:
        raise NotFound(f"Playbook with id {playbook_id} not found")
    return playbook


def with_actions(playbook):
    """Return the playbook with its ordered actions and progress counts."""
    steps = actions.find_by_playbook(playbook["playbook_id"])
    return {
        **playbook,
        "total_actions": len(steps),
        "completed_actions": sum(step["status"] == ActionStatus.COMPLETED for step in steps),
        "actions": steps,
    }


def validate_assignee(value):
    """Check that ``value`` is the id of an existing security analyst or administrator."""
    user_id = validate_positive_int(value, "assigned_user_id")
    user = users.find_by_id(user_id)
    if user is None:
        raise NotFound(f"User with id {user_id} not found")
    if user["role"] not in RESPONDER_ROLES:
        raise ValidationError(f"User '{user['username']}' has role '{user['role']}': response actions can only "
                              "be assigned to security analysts or administrators")
    return user_id


def validate_initial_actions(value):
    """Validate the optional list of action descriptions given when a playbook is created."""
    if not isinstance(value, list) or not value:
        raise ValidationError("'actions' must be a non-empty list of action descriptions")
    if len(value) > MAX_INITIAL_ACTIONS:
        raise ValidationError(f"'actions' can contain at most {MAX_INITIAL_ACTIONS} steps")
    return [clean_string(description, f"actions[{index}]", max_length=500)
            for index, description in enumerate(value)]


@bp.route("/playbooks", methods=["POST"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN)
def create_playbook():
    """Create Response Playbook.

    Request body: ``playbook_name, description, incident_category, severity_level`` and
    optionally ``actions`` (a list of action descriptions, stored as steps 1, 2, 3, ...).
    ``created_by`` is the logged-in administrator.
    Responses: ``201`` created, ``400`` validation error, ``403`` not admin, ``409`` name already used.
    """
    data = get_json_body()
    fields = ("playbook_name", "description", "incident_category", "severity_level")
    reject_unknown_fields(data, fields + ("actions",))
    require_fields(data, fields)

    name = clean_string(data["playbook_name"], "playbook_name", max_length=150)
    description = clean_string(data["description"], "description", max_length=2000)
    category = clean_string(data["incident_category"], "incident_category", max_length=100)
    severity = validate_choice(data["severity_level"], "severity_level", Severity.ALL)
    initial_actions = validate_initial_actions(data["actions"]) if "actions" in data else []

    if playbooks.find_by_name(name):
        raise Conflict(f"A playbook named '{name}' already exists")

    playbook = playbooks.add({
        "playbook_name": name,
        "description": description,
        "incident_category": category,
        "severity_level": severity,
        "created_by": current_user()["user_id"],
        "creation_date": utc_now(),
    })
    for step_number, action_description in enumerate(initial_actions, start=1):
        action = actions.add({
            "playbook_id": playbook["playbook_id"],
            "action_description": action_description,
            "step_number": step_number,
            "status": ActionStatus.PENDING,
        })
        workflow_alerts.record_status(action, current_user()["user_id"])
    log_event("PLAYBOOK_CREATED", f"Playbook '{name}' ({category}, {severity}) created with "
                                  f"{len(initial_actions)} action(s)")
    get_db().commit()   # the playbook, all its steps and the audit entry are saved together
    return success(with_actions(playbook), "Playbook created successfully", 201)


@bp.route("/playbooks", methods=["GET"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def get_all_playbooks():
    """Retrieve All Playbooks (each with its number of actions and of completed actions)."""
    records = playbooks.find_all_with_progress()
    return success(records, f"{len(records)} playbook(s) found")


@bp.route("/playbooks/<int:playbook_id>", methods=["GET"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def get_playbook(playbook_id):
    """Retrieve Specific Playbook, including its response actions in step order.

    Responses: ``200`` found, ``404`` not found.
    """
    return success(with_actions(find_playbook_or_404(playbook_id)))


@bp.route("/playbooks/<int:playbook_id>/actions", methods=["POST"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.ANALYST)
def add_response_action(playbook_id):
    """Add Response Action.

    Request body: ``action_description, step_number`` and optionally ``assigned_user_id``.
    ``step_number`` must be the next step of the playbook (steps are 1, 2, 3, ... without gaps).
    New actions start as ``Pending``.
    Responses: ``201`` added, ``400`` validation error / step out of order, ``403`` not allowed,
    ``404`` playbook or user not found, ``409`` step number already used.
    """
    playbook = find_playbook_or_404(playbook_id)
    data = get_json_body()
    fields = ("action_description", "step_number")
    reject_unknown_fields(data, fields + ("assigned_user_id",))
    require_fields(data, fields)

    description = clean_string(data["action_description"], "action_description", max_length=500)
    step_number = validate_positive_int(data["step_number"], "step_number")
    assignee = validate_assignee(data["assigned_user_id"]) if "assigned_user_id" in data else None

    if actions.find_one_where(playbook_id=playbook_id, step_number=step_number):
        raise Conflict(f"Step {step_number} already exists in playbook {playbook_id}")
    next_step = actions.last_step(playbook_id) + 1
    if step_number != next_step:
        raise ValidationError(f"Steps must be added in order: the next step of playbook {playbook_id} "
                              f"is {next_step}, not {step_number}")

    action = actions.add({
        "playbook_id": playbook_id,
        "action_description": description,
        "step_number": step_number,
        "status": ActionStatus.PENDING,
        "assigned_user_id": assignee,
    })
    workflow_alerts.record_status(action, current_user()["user_id"])
    log_event("RESPONSE_ACTION_ADDED", f"Step {step_number} added to playbook '{playbook['playbook_name']}'")
    get_db().commit()
    return success(action, f"Step {step_number} added to playbook {playbook_id}", 201)


@bp.route("/actions/<int:action_id>/status", methods=["PUT"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.ANALYST)
def update_action_status(action_id):
    """Update Response Action Status.

    Request body (any of): ``status, assigned_user_id, completion_date``.
    ``status`` may only move to the next step: Pending -> In Progress -> Completed.
    A step can only start when all earlier steps are Completed. Starting an unassigned
    action assigns it to the current user. ``completion_date`` defaults to now when the
    action is Completed and is only accepted for Completed actions. Completed actions are locked.
    Responses: ``200`` updated, ``400`` validation / workflow error, ``403`` action assigned to
    someone else, ``404`` action or user not found.
    """
    action = actions.find_by_id(action_id)
    if action is None:
        raise NotFound(f"Response action with id {action_id} not found")
    user = current_user()
    if user["role"] == Role.ANALYST and action["assigned_user_id"] not in (None, user["user_id"]):
        deny("This response action is assigned to another user")
    if action["status"] == ActionStatus.COMPLETED:
        raise ValidationError(f"Action {action_id} is already Completed and can no longer be changed")

    data = get_json_body()
    reject_unknown_fields(data, ("status", "assigned_user_id", "completion_date"))

    changes = {}
    if "assigned_user_id" in data:
        changes["assigned_user_id"] = validate_assignee(data["assigned_user_id"])
    if "status" in data:
        changes["status"] = validate_transition(action["status"], data["status"], ActionStatus.LIFECYCLE)
        if changes["status"] == ActionStatus.IN_PROGRESS:
            waiting = actions.unfinished_before(action["playbook_id"], action["step_number"])
            if waiting:
                steps = ", ".join(str(step["step_number"]) for step in waiting)
                raise ValidationError(f"Step {action['step_number']} cannot start before step(s) {steps} "
                                      "are Completed")
            if not action["assigned_user_id"]:
                changes.setdefault("assigned_user_id", user["user_id"])
    if "completion_date" in data:
        changes["completion_date"] = validate_date(data["completion_date"], "completion_date")

    new_status = changes.get("status", action["status"])
    if "completion_date" in changes and new_status != ActionStatus.COMPLETED:
        raise ValidationError("completion_date can only be set when the action is Completed")
    if new_status == ActionStatus.COMPLETED:
        changes.setdefault("completion_date", utc_now())

    updated = actions.change(action_id, changes)
    if updated["status"] != action["status"]:
        workflow_alerts.record_status(updated, user["user_id"])
    description = f"Action {action_id} (step {action['step_number']} of playbook {action['playbook_id']})"
    if "status" in changes:
        description += f" moved from '{action['status']}' to '{updated['status']}'"
    if updated["assigned_user_id"] != action["assigned_user_id"]:
        description += f", assigned to user {updated['assigned_user_id']}"
    log_event("RESPONSE_ACTION_UPDATED", description)
    get_db().commit()
    return success(updated, f"Step {updated['step_number']} is now {updated['status']}")


@bp.route("/playbooks/<int:playbook_id>", methods=["DELETE"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN)
def delete_playbook(playbook_id):
    """Delete Playbook (Security Administrator only); its response actions are deleted with it.

    Responses: ``200`` deleted, ``403`` not admin, ``404`` not found.
    """
    playbook = find_playbook_or_404(playbook_id)
    action_count = len(actions.find_by_playbook(playbook_id))
    playbooks.delete(playbook_id)
    log_event("PLAYBOOK_DELETED", f"Playbook '{playbook['playbook_name']}' (id {playbook_id}) and its "
                                  f"{action_count} action(s) deleted", severity=LogSeverity.WARNING)
    return success(message=f"Playbook {playbook_id} and its {action_count} action(s) deleted successfully")


# --- Enhancement: Incomplete Workflow Alerts ---------------------------------

@bp.route("/playbooks/workflow-alerts", methods=["POST"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN)
def scan_workflow_alerts():
    """Alert the owners of playbook steps that have stalled.

    Optional request body: ``{"stale_after_minutes": 60}`` (0 to 10080; default 60). A step is
    stalled when it is not Completed, its playbook has started, and it has kept its status at
    least that long. Each stalled step is alerted once per status, through ``POST /notifications``
    on the Notification service.
    Responses: ``200`` scan result, ``400`` invalid threshold, ``403`` not admin,
    ``503`` the Notification service could not be reached (failed alerts are retried next scan).
    """
    data = request.get_json(silent=True) or {}
    if not isinstance(data, dict):
        raise ValidationError("Request body must be a JSON object")
    reject_unknown_fields(data, ("stale_after_minutes",))
    minutes = data.get("stale_after_minutes", workflow_alerts.DEFAULT_STALE_MINUTES)
    if isinstance(minutes, bool) or not isinstance(minutes, int) or not 0 <= minutes <= workflow_alerts.MAX_STALE_MINUTES:
        raise ValidationError(f"'stale_after_minutes' must be an integer between 0 and "
                              f"{workflow_alerts.MAX_STALE_MINUTES}")

    result = workflow_alerts.scan(minutes)
    unreachable = [item for item in result["failed"] if item["error_status"] == 503]
    log_event("WORKFLOW_ALERT_SCAN",
              f"Stalled steps (>= {minutes} min): {result['checked']}; alerts sent: {len(result['sent'])}, "
              f"skipped: {len(result['skipped'])}, failed: {len(result['failed'])}",
              severity=LogSeverity.ERROR if result["failed"] else LogSeverity.INFO)
    if unreachable and not result["sent"]:
        raise ServiceUnavailable(f"Notification service unavailable: {len(unreachable)} workflow alert(s) could not "
                                 "be sent and will be retried on the next scan")
    return success(result, f"{result['checked']} stalled step(s): {len(result['sent'])} alert(s) sent, "
                           f"{len(result['skipped'])} skipped, {len(result['failed'])} failed")


@bp.route("/playbooks/workflow-alerts", methods=["GET"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.AUDITOR)
def get_workflow_alerts():
    """Retrieve the history of incomplete-workflow alerts (newest first)."""
    history = workflow_alerts.alert_history()
    return success(history, f"{len(history)} workflow alert(s) found")


# --- Enhancement: Security Response Recommendation ---------------------------

def _read_limit():
    raw = request.args.get("limit", str(recommendations.DEFAULT_LIMIT))
    if not raw.isdigit() or not 1 <= int(raw) <= recommendations.MAX_LIMIT:
        raise ValidationError(f"'limit' must be an integer between 1 and {recommendations.MAX_LIMIT}")
    return int(raw)


@bp.route("/playbooks/recommendations", methods=["GET"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.ANALYST)
def recommend_playbooks():
    """Recommend playbooks for an incident described by query parameters.

    Query parameters: ``incident_category`` (required), ``severity_level`` (required), ``limit`` (1-10).
    Example: ``/playbooks/recommendations?incident_category=Phishing Attack&severity_level=High``.
    Responses: ``200`` ranked playbooks with reasons (or a baseline plan), ``400`` invalid input,
    ``403`` not admin/analyst.
    """
    reject_unknown_fields(request.args, ("incident_category", "severity_level", "limit"))
    require_fields(request.args, ("incident_category", "severity_level"))
    category = clean_string(request.args["incident_category"], "incident_category", max_length=100)
    severity = validate_choice(request.args["severity_level"], "severity_level", Severity.ALL)
    result = recommendations.recommend(category, severity, _read_limit())
    found = len(result["recommendations"])
    return success(result, f"{found} playbook(s) recommended" if found
                   else "No matching playbook: baseline response plan returned")


@bp.route("/playbooks/recommendations/incident/<int:incident_id>", methods=["GET"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.ANALYST)
def recommend_playbooks_for_incident(incident_id):
    """Recommend playbooks for a stored incident, read from the Incident service API.

    Responses: ``200`` ranked playbooks, ``403`` incident not visible to the user, ``404`` incident
    not found, ``503`` Incident service unavailable.
    """
    incident = recommendations.fetch_incident(incident_id)
    result = recommendations.recommend(incident["category"], incident["severity"], _read_limit())
    result = {"incident_id": incident_id, "incident_title": incident.get("title"), **result}
    found = len(result["recommendations"])
    return success(result, f"{found} playbook(s) recommended for incident {incident_id}" if found
                   else f"No matching playbook for incident {incident_id}: baseline response plan returned")


@bp.route("/playbooks/fault-demo", methods=["GET"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN)
def playbook_fault_demo():
    """Simulate an unexpected server error (only when ``ENABLE_FAULT_DEMO=1``, otherwise ``404``)."""
    if os.environ.get("ENABLE_FAULT_DEMO") != "1":
        raise NotFound("Fault demo is disabled")
    raise RuntimeError("Simulated failure inside the Playbook service (fault demo)")
