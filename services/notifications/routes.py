"""Service 8: Notification and Alert Management.

Stores notifications/alerts for users (incident assignments, threat alerts, ...).
Other services create notifications by calling ``POST /notifications`` through
:class:`~common.service_client.ServiceClient`; for example the Vulnerability service
sends a ``Vulnerability Alert`` to the asset owner for every High/Critical vulnerability.

Notification status: ``Unread`` when created, ``Read`` (with ``read_date``) once marked as read.
Analysts and employees only ever see their own notifications; admins and auditors see everyone's.
"""

from flask import Blueprint, request

from common.audit import log_event
from common.auth import author, current_user, deny, ensure_self_or_roles, require_roles
from common.constants import LogSeverity, NotificationStatus, NotificationType, Role, Severity
from common.errors import NotFound, ValidationError
from common.responses import get_json_body, success
from common.validators import (clean_string, reject_unknown_fields, require_fields, validate_choice,
                               validate_positive_int)
from database import utc_now
from services.notifications.models import NotificationRepository
from services.users.models import UserRepository

bp = Blueprint("notifications", __name__)
notifications = NotificationRepository()
users = UserRepository()

#: Roles that may see every user's notifications.
OVERSIGHT_ROLES = (Role.ADMIN, Role.AUDITOR)
SEARCH_FILTERS = ("user_id", "notification_type", "severity_level", "status")


def find_notification_or_404(notification_id):
    notification = notifications.find_by_id(notification_id)
    if notification is None:
        raise NotFound(f"Notification with id {notification_id} not found")
    return notification


def count_unread(records):
    return sum(record["status"] == NotificationStatus.UNREAD for record in records)


@bp.route("/notifications", methods=["POST"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN)
def create_notification():
    """Create Notification.

    Request body: ``user_id, title, message, notification_type, severity_level``.
    New notifications are always ``Unread``.
    Responses: ``201`` created, ``400`` validation error, ``403`` not admin, ``404`` user not found.
    """
    data = get_json_body()
    fields = ("user_id", "title", "message", "notification_type", "severity_level")
    reject_unknown_fields(data, fields)
    require_fields(data, fields)

    user_id = validate_positive_int(data["user_id"], "user_id")
    title = clean_string(data["title"], "title", max_length=150)
    message = clean_string(data["message"], "message", max_length=1000)
    notification_type = validate_choice(data["notification_type"], "notification_type", NotificationType.ALL)
    severity = validate_choice(data["severity_level"], "severity_level", Severity.ALL)

    recipient = users.find_by_id(user_id)
    if recipient is None:
        raise NotFound(f"User with id {user_id} not found")

    notification = notifications.insert({
        "user_id": user_id,
        "title": title,
        "message": message,
        "notification_type": notification_type,
        "severity_level": severity,
        "status": NotificationStatus.UNREAD,
        "creation_date": utc_now(),
    })
    log_event("NOTIFICATION_CREATED",
              f"{notification_type} ({severity}) sent to '{recipient['username']}': {title}")
    return success(notification, "Notification created successfully", 201)


@bp.route("/notifications/user/<int:user_id>", methods=["GET"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.ANALYST, Role.EMPLOYEE, Role.AUDITOR)
def get_user_notifications(user_id):
    """Retrieve User Notifications.

    Admins and auditors can view anyone's; analysts and employees only their own.
    A user with no notifications gets an empty list.
    Responses: ``200`` list (may be empty), ``403`` someone else's, ``404`` user not found.
    """
    ensure_self_or_roles(user_id, *OVERSIGHT_ROLES)
    if users.find_by_id(user_id) is None:
        raise NotFound(f"User with id {user_id} not found")
    records = notifications.search(exact={"user_id": user_id})
    return success(records, f"{len(records)} notification(s) found, {count_unread(records)} unread")


@bp.route("/notifications/<int:notification_id>", methods=["GET"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.ANALYST, Role.EMPLOYEE, Role.AUDITOR)
def get_notification(notification_id):
    """Retrieve Specific Notification (analysts/employees: only their own).

    Responses: ``200`` found, ``403`` someone else's, ``404`` not found.
    """
    notification = find_notification_or_404(notification_id)
    ensure_self_or_roles(notification["user_id"], *OVERSIGHT_ROLES)
    return success(notification)


@bp.route("/notifications/<int:notification_id>/read", methods=["PUT"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.ANALYST, Role.EMPLOYEE)
def mark_notification_read(notification_id):
    """Mark Notification as Read (no request body needed).

    Sets ``status`` to ``Read`` and ``read_date`` to now. Marking an already-read
    notification again is harmless: it stays ``Read`` and keeps its original ``read_date``.
    Analysts and employees can only mark their own notifications.
    Responses: ``200`` marked (or already read), ``403`` someone else's, ``404`` not found.
    """
    notification = find_notification_or_404(notification_id)
    ensure_self_or_roles(notification["user_id"], Role.ADMIN)

    if notification["status"] == NotificationStatus.READ:
        return success(notification, f"Notification {notification_id} was already marked as read "
                                     f"on {notification['read_date']}")

    updated = notifications.update(notification_id, {"status": NotificationStatus.READ, "read_date": utc_now()})
    log_event("NOTIFICATION_READ", f"Notification {notification_id} marked as read")
    return success(updated, "Notification marked as read")


@bp.route("/notifications/search", methods=["GET"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN, Role.ANALYST, Role.AUDITOR)
def search_notifications():
    """Search Notifications.

    Query parameters (combine any, all must match): ``user_id``, ``notification_type``,
    ``severity_level``, ``status``. Example: ``/notifications/search?status=Unread&severity_level=High``.
    Analysts only search their own notifications (``user_id`` defaults to themselves).
    Responses: ``200`` matching list (may be empty), ``400`` invalid filter, ``403`` another user's.
    """
    reject_unknown_fields(request.args, SEARCH_FILTERS)
    exact = {}
    if "user_id" in request.args:
        user_id = request.args["user_id"]
        if not user_id.isdigit() or int(user_id) == 0:
            raise ValidationError("'user_id' must be a positive integer")
        exact["user_id"] = int(user_id)
    if "notification_type" in request.args:
        exact["notification_type"] = validate_choice(request.args["notification_type"], "notification_type",
                                                     NotificationType.ALL)
    if "severity_level" in request.args:
        exact["severity_level"] = validate_choice(request.args["severity_level"], "severity_level", Severity.ALL)
    if "status" in request.args:
        exact["status"] = validate_choice(request.args["status"], "status", NotificationStatus.ALL)

    user = current_user()
    if user["role"] not in OVERSIGHT_ROLES:
        if exact.setdefault("user_id", user["user_id"]) != user["user_id"]:
            deny("You can only search your own notifications")

    results = notifications.search(exact=exact)
    return success(results, f"{len(results)} notification(s) found")


@bp.route("/notifications/<int:notification_id>", methods=["DELETE"])
@author("Taha Ramadan")
@require_roles(Role.ADMIN)
def delete_notification(notification_id):
    """Delete Notification (Security Administrator only).

    Responses: ``200`` deleted, ``403`` not admin, ``404`` not found.
    """
    notification = find_notification_or_404(notification_id)
    notifications.delete(notification_id)
    log_event("NOTIFICATION_DELETED",
              f"Notification {notification_id} ('{notification['title']}') of user {notification['user_id']} deleted",
              severity=LogSeverity.WARNING)
    return success(message=f"Notification {notification_id} deleted successfully")
