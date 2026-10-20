"""Service 5: Security Audit Logging.

Records and exposes security activity. Login, failed login, user creation,
permission violations and every data modification are already logged
automatically by ``common/audit.py``; this service exposes those records.
TODO (service owner): implement each route and put your full name in @author.
"""

from flask import Blueprint

from common.auth import author, require_roles
from common.constants import Role
from common.errors import NotImplementedYet
from services.audit_logs.models import LogRepository

bp = Blueprint("audit_logs", __name__)
logs = LogRepository()


@bp.route("/logs", methods=["POST"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def create_log():
    """Create Log Record (user_id, action, description, severity_level, related_service).

    Set ``g.audit_logged = True`` after inserting, so the automatic
    data-modification hook does not log this request a second time.
    """
    raise NotImplementedYet("Create Log Record")


@bp.route("/logs", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.AUDITOR)
def get_all_logs():
    """Retrieve All Logs."""
    raise NotImplementedYet("Retrieve All Logs")


@bp.route("/logs/<int:log_id>", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.AUDITOR, Role.ANALYST)
def get_log(log_id):
    """Retrieve Specific Log."""
    raise NotImplementedYet("Retrieve Specific Log")


@bp.route("/logs/search", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.AUDITOR, Role.ANALYST)
def search_logs():
    """Search Logs by user, date (use ``search(date_from=..., date_to=..., date_column="timestamp")``),
    action, severity_level, related_service."""
    raise NotImplementedYet("Search Logs")


@bp.route("/logs/<int:log_id>", methods=["DELETE"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def delete_log(log_id):
    """Delete Logs (administrators only)."""
    raise NotImplementedYet("Delete Logs")


@bp.route("/logs/user/<int:user_id>", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.AUDITOR)
def get_logs_by_user(user_id):
    """Retrieve Logs By User (return an empty list, not an error, when the user has no logs)."""
    raise NotImplementedYet("Retrieve Logs By User")
