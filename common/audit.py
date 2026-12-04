"""Automatic security audit logging (feeds Service 5: Security Audit Logging).

Two ways logs get created:

1. **Explicitly**, by calling :func:`log_event` for important events
   (login, failed login, user creation/deletion, role change, permission
   violations, incident assignment, ...).
2. **Automatically**, by :func:`register_audit_hooks`: every successful
   ``POST``/``PUT``/``PATCH``/``DELETE`` request that did not already call
   :func:`log_event` is recorded as a data-modification event.
"""

from flask import g, request

from common.constants import LogSeverity
from database import get_db, utc_now

MODIFYING_METHODS = ("POST", "PUT", "PATCH", "DELETE")


def log_event(action, description, severity=LogSeverity.INFO, service=None, user=None, commit=True):
    """Write one audit log record.

    :param action: Short upper-case action name, e.g. ``"LOGIN_SUCCESS"``, ``"USER_DELETED"``
    :type action: str
    :param description: Human-readable details
    :type description: str
    :param severity: One of :class:`~common.constants.LogSeverity`
    :type severity: str
    :param service: Related service; defaults to the blueprint handling the request
    :type service: str
    :param user: ``{"user_id", "username"}`` of the actor; defaults to the logged-in user
    :type user: dict
    :param commit: ``False`` saves the record in the same commit as the change it describes
        (the caller commits); see :meth:`database.Repository.update`
    """
    if user is None:
        user = g.get("current_user")
    if service is None:
        service = request.blueprint if request else None
    try:
        db = get_db()
        db.execute(
            "INSERT INTO logs (user_id, username, action, description, timestamp, severity_level, related_service)"
            " VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                user.get("user_id") if user else None,
                user.get("username") if user else None,
                action,
                description,
                utc_now(),
                severity,
                service,
            ),
        )
        if commit:
            db.commit()
        g.audit_logged = True
    except Exception:  # Logging must never break the request itself.
        from flask import current_app
        current_app.logger.exception("Could not write audit log '%s'", action)


def register_audit_hooks(app):
    """Log every successful data-modifying request that was not already logged."""

    @app.after_request
    def auto_log_modifications(response):
        if (
            request.method in MODIFYING_METHODS
            and response.status_code < 400
            and request.endpoint
            and not g.get("audit_logged")
        ):
            log_event(
                action=f"DATA_MODIFICATION:{request.endpoint}",
                description=f"{request.method} {request.path} -> {response.status_code}",
            )
        return response
