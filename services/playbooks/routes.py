"""Service 9: Security Playbook and Response Automation.

Manages incident response playbooks and their ordered response actions.
Action status lifecycle: Pending -> In Progress -> Completed
(enforce with ``validate_transition(current, new, ActionStatus.LIFECYCLE)``).
TODO (service owner): implement each route and put your full name in @author.
"""

from flask import Blueprint

from common.auth import author, require_roles
from common.constants import Role
from common.errors import NotImplementedYet
from services.playbooks.models import PlaybookRepository, ResponseActionRepository

bp = Blueprint("playbooks", __name__)
playbooks = PlaybookRepository()
actions = ResponseActionRepository()


@bp.route("/playbooks", methods=["POST"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def create_playbook():
    """Create Response Playbook (playbook_name, description, incident_category, severity_level)."""
    raise NotImplementedYet("Create Response Playbook")


@bp.route("/playbooks", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def get_all_playbooks():
    """Retrieve All Playbooks."""
    raise NotImplementedYet("Retrieve All Playbooks")


@bp.route("/playbooks/<int:playbook_id>", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def get_playbook(playbook_id):
    """Retrieve Specific Playbook, including its actions (``actions.find_by_playbook``)."""
    raise NotImplementedYet("Retrieve Specific Playbook")


@bp.route("/playbooks/<int:playbook_id>/actions", methods=["POST"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST)
def add_response_action(playbook_id):
    """Add Response Action (action_description, step_number; step numbers are unique per playbook)."""
    raise NotImplementedYet("Add Response Action")


@bp.route("/actions/<int:action_id>/status", methods=["PUT"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST)
def update_action_status(action_id):
    """Update Response Action Status (status, assigned_user_id, completion_date)."""
    raise NotImplementedYet("Update Response Action Status")


@bp.route("/playbooks/<int:playbook_id>", methods=["DELETE"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def delete_playbook(playbook_id):
    """Delete Playbook (its actions are deleted with it)."""
    raise NotImplementedYet("Delete Playbook")
