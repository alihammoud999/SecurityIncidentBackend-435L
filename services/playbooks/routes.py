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
"""

from flask import Blueprint

from common.audit import log_event
from common.auth import author, current_user, deny, require_roles
from common.constants import ActionStatus, LogSeverity, Role, Severity
from common.errors import Conflict, NotFound, ValidationError
from common.responses import get_json_body, success
from common.validators import (clean_string, reject_unknown_fields, require_fields, validate_choice, validate_date,
                               validate_positive_int, validate_transition)
from database import utc_now
from services.playbooks.models import PlaybookRepository, ResponseActionRepository
from services.users.models import UserRepository

bp = Blueprint("playbooks", __name__)
playbooks = PlaybookRepository()
actions = ResponseActionRepository()
users = UserRepository()

#: Roles that can be assigned response actions.
RESPONDER_ROLES = (Role.ADMIN, Role.ANALYST)
MAX_INITIAL_ACTIONS = 50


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

    playbook = playbooks.insert({
        "playbook_name": name,
        "description": description,
        "incident_category": category,
        "severity_level": severity,
        "created_by": current_user()["user_id"],
        "creation_date": utc_now(),
    })
    for step_number, action_description in enumerate(initial_actions, start=1):
        actions.insert({
            "playbook_id": playbook["playbook_id"],
            "action_description": action_description,
            "step_number": step_number,
            "status": ActionStatus.PENDING,
        })
    log_event("PLAYBOOK_CREATED", f"Playbook '{name}' ({category}, {severity}) created with "
                                  f"{len(initial_actions)} action(s)")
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

    action = actions.insert({
        "playbook_id": playbook_id,
        "action_description": description,
        "step_number": step_number,
        "status": ActionStatus.PENDING,
        "assigned_user_id": assignee,
    })
    log_event("RESPONSE_ACTION_ADDED", f"Step {step_number} added to playbook '{playbook['playbook_name']}'")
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

    updated = actions.update(action_id, changes)
    description = f"Action {action_id} (step {action['step_number']} of playbook {action['playbook_id']})"
    if "status" in changes:
        description += f" moved from '{action['status']}' to '{updated['status']}'"
    if updated["assigned_user_id"] != action["assigned_user_id"]:
        description += f", assigned to user {updated['assigned_user_id']}"
    log_event("RESPONSE_ACTION_UPDATED", description)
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
