"""Service 3: Incident Management.

Manages incidents through their lifecycle:
Open -> Under Investigation -> Mitigated -> Resolved -> Closed
(enforce with ``validate_transition(current, new, IncidentStatus.LIFECYCLE)``).
TODO (service owner): implement each route and put your full name in @author.
"""

from flask import Blueprint

from common.auth import author, require_roles
from common.constants import Role
from common.errors import NotImplementedYet
from services.incidents.models import IncidentRepository, InvestigationNoteRepository

bp = Blueprint("incidents", __name__)
incidents = IncidentRepository()
notes = InvestigationNoteRepository()


@bp.route("/incidents", methods=["POST"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.EMPLOYEE)
def create_incident():
    """Create Incident (title, description, category, severity, asset_id; reporter = logged-in user)."""
    raise NotImplementedYet("Create Incident")


@bp.route("/incidents", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.AUDITOR)
def get_all_incidents():
    """Retrieve All Incidents."""
    raise NotImplementedYet("Retrieve All Incidents")


@bp.route("/incidents/<int:incident_id>", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.EMPLOYEE, Role.AUDITOR)
def get_incident(incident_id):
    """Retrieve Specific Incident (with its investigation notes).

    Analyst: only incidents assigned to them. Employee: only incidents they reported.
    """
    raise NotImplementedYet("Retrieve Specific Incident")


@bp.route("/incidents/<int:incident_id>/assign", methods=["PUT"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def assign_incident(incident_id):
    """Assign Incident to Analyst (analyst_id must be a user with role 'analyst').

    Must be recorded in the audit logs (``log_event``) and should notify the analyst
    through the Notification service (``ServiceClient().post("/notifications", ...)``).
    """
    raise NotImplementedYet("Assign Incident to Analyst")


@bp.route("/incidents/<int:incident_id>/status", methods=["PUT"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST)
def update_incident_status(incident_id):
    """Update Incident Status (only the next status in the lifecycle is allowed)."""
    raise NotImplementedYet("Update Incident Status")


@bp.route("/incidents/<int:incident_id>/notes", methods=["POST"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST)
def add_investigation_note(incident_id):
    """Add Investigation Notes (note_content; analyst = logged-in user)."""
    raise NotImplementedYet("Add Investigation Notes")
