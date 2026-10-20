"""Service 8: Notification and Alert Management.

Stores notifications/alerts for users (incident assignments, threat alerts, ...).
Other services create notifications by calling ``POST /notifications`` through
:class:`~common.service_client.ServiceClient`.
TODO (service owner): implement each route and put your full name in @author.
"""

from flask import Blueprint

from common.auth import author, require_roles
from common.constants import Role
from common.errors import NotImplementedYet
from services.notifications.models import NotificationRepository

bp = Blueprint("notifications", __name__)
notifications = NotificationRepository()


@bp.route("/notifications", methods=["POST"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def create_notification():
    """Create Notification (user_id, title, message, notification_type, severity_level)."""
    raise NotImplementedYet("Create Notification")


@bp.route("/notifications/user/<int:user_id>", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.EMPLOYEE, Role.AUDITOR)
def get_user_notifications(user_id):
    """Retrieve User Notifications.

    Analysts and employees: only their own (``ensure_self_or_roles(user_id, Role.ADMIN, Role.AUDITOR)``).
    """
    raise NotImplementedYet("Retrieve User Notifications")


@bp.route("/notifications/<int:notification_id>", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.EMPLOYEE, Role.AUDITOR)
def get_notification(notification_id):
    """Retrieve Specific Notification (analysts/employees: only their own)."""
    raise NotImplementedYet("Retrieve Specific Notification")


@bp.route("/notifications/<int:notification_id>/read", methods=["PUT"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.EMPLOYEE)
def mark_notification_read(notification_id):
    """Mark Notification as Read (set status 'Read' and read_date)."""
    raise NotImplementedYet("Mark Notification as Read")


@bp.route("/notifications/search", methods=["GET"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def search_notifications():
    """Search Notifications by user_id, notification_type, severity_level, status."""
    raise NotImplementedYet("Search Notifications")


@bp.route("/notifications/<int:notification_id>", methods=["DELETE"])
@author("TODO - Full Student Name")
@require_roles(Role.ADMIN)
def delete_notification(notification_id):
    """Delete Notification."""
    raise NotImplementedYet("Delete Notification")
