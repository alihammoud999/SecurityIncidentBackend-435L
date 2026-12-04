"""Enhancement (Taha Ramadan): Incomplete Workflow Alerts (Playbooks -> Notifications).

A response playbook that has been started but then stalls (a step left ``Pending`` or
``In Progress`` for too long) is a real risk during an incident. This module finds such
steps and alerts the responsible person through the Notification service API.

Design:

* **Status age:** the shared ``response_actions`` table only stores the current status,
  so every status change is also recorded in ``action_status_history`` (``tables.sql``).
  The age of a step is "now - time it entered its current status" (the playbook's
  creation date for older rows without history).
* **Only workflows in progress:** a playbook none of whose steps has started yet is a
  template waiting to be used, so it is not alerted.
* **Recipient:** the step's assignee, or else the playbook's creator.
* **No duplicates:** one alert per step and status; a step that moves on and stalls
  again is alerted again. Failed alerts are retried by the next scan.
* **Service call:** alerts are sent with ``POST /notifications`` on the Notification
  service (``NOTIFICATIONS_URL``), forwarding the administrator's token. If that service
  is down, the scan answers ``503`` and keeps the failed alerts for the next scan.
"""

import os
from datetime import datetime, timezone

from flask import current_app

from common.constants import ActionStatus, NotificationType
from common.errors import APIError
from common.service_client import ServiceClient
from database import get_db, utc_now

DEFAULT_STALE_MINUTES = 60
MAX_STALE_MINUTES = 7 * 24 * 60
ALERT_SENT = "Sent"
ALERT_FAILED = "Failed"

_TABLES_SQL = os.path.join(os.path.dirname(os.path.abspath(__file__)), "tables.sql")
_ready_databases = set()


def ensure_tables():
    """Create the enhancement's tables if this database does not have them yet."""
    database = current_app.config["DATABASE"]
    if database in _ready_databases:
        return
    db = get_db()
    with open(_TABLES_SQL, encoding="utf-8") as sql_file:
        db.executescript(sql_file.read())
    db.commit()
    _ready_databases.add(database)


def record_status(action, changed_by=None):
    """Remember that ``action`` entered its current status now (committed by the caller's request)."""
    ensure_tables()
    db = get_db()
    db.execute(
        "INSERT INTO action_status_history (action_id, playbook_id, status, changed_by, changed_at)"
        " VALUES (?, ?, ?, ?, ?)",
        (action["action_id"], action["playbook_id"], action["status"], changed_by, utc_now()),
    )


def send_notification(payload):
    """Create a notification through the Notification service API (replaced in the tests)."""
    base_url = os.environ.get("NOTIFICATIONS_URL") or current_app.config["SERVICE_BASE_URL"]
    return ServiceClient(base_url=base_url).post("/notifications", json=payload)


def _parse(timestamp):
    return datetime.fromisoformat(timestamp.replace("Z", "+00:00"))


def find_stalled_actions(stale_after_minutes, now=None):
    """Return the unfinished steps of started playbooks that have kept their status too long.

    Each result has the action columns plus ``playbook_name``, ``severity_level``,
    ``created_by``, ``status_since`` and ``minutes_in_status``.
    """
    ensure_tables()
    now = now or datetime.now(timezone.utc)
    rows = get_db().execute(
        "SELECT a.*, p.playbook_name, p.severity_level, p.created_by,"
        " COALESCE((SELECT h.changed_at FROM action_status_history h WHERE h.action_id = a.action_id"
        "           ORDER BY h.history_id DESC LIMIT 1), p.creation_date) AS status_since"
        " FROM response_actions a JOIN playbooks p ON p.playbook_id = a.playbook_id"
        " WHERE a.status != ?"
        "   AND EXISTS (SELECT 1 FROM response_actions s WHERE s.playbook_id = a.playbook_id AND s.status != ?)"
        " ORDER BY a.playbook_id, a.step_number",
        (ActionStatus.COMPLETED, ActionStatus.PENDING),
    ).fetchall()

    stalled = []
    for row in rows:
        action = dict(row)
        minutes = (now - _parse(action["status_since"])).total_seconds() / 60
        if minutes >= stale_after_minutes:
            action["minutes_in_status"] = round(minutes, 1)
            stalled.append(action)
    return stalled


def already_alerted(action):
    """``True`` if this step was already successfully alerted in its current status."""
    row = get_db().execute(
        "SELECT 1 FROM workflow_alerts WHERE action_id = ? AND status_at_alert = ? AND delivery_status = ?",
        (action["action_id"], action["status"], ALERT_SENT),
    ).fetchone()
    return row is not None


def _record_alert(action, recipient_id, notification_id, status, error=None):
    db = get_db()
    db.execute(
        "INSERT INTO workflow_alerts (action_id, playbook_id, status_at_alert, recipient_id, notification_id,"
        " delivery_status, error, alert_date) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (action["action_id"], action["playbook_id"], action["status"], recipient_id, notification_id,
         status, error, utc_now()),
    )
    db.commit()


def build_payload(action, recipient_id):
    """Notification sent for one stalled step."""
    hours = action["minutes_in_status"] / 60
    age = f"{hours:.1f} hour(s)" if hours >= 1 else f"{action['minutes_in_status']:.0f} minute(s)"
    return {
        "user_id": recipient_id,
        "title": f"Incomplete workflow: step {action['step_number']} of '{action['playbook_name']}'"[:150],
        "message": (f"Step {action['step_number']} ('{action['action_description']}') of playbook "
                    f"'{action['playbook_name']}' has been {action['status']} for {age}. "
                    "Please continue the response or reassign the step.")[:1000],
        "notification_type": NotificationType.SECURITY_ALERT,
        "severity_level": action["severity_level"],
    }


def scan(stale_after_minutes=DEFAULT_STALE_MINUTES, now=None):
    """Find stalled steps and alert their owners.

    :return: ``{"checked", "sent", "skipped", "failed"}`` (lists of short dicts)
    """
    result = {"checked": 0, "sent": [], "skipped": [], "failed": []}
    for action in find_stalled_actions(stale_after_minutes, now):
        result["checked"] += 1
        brief = {"action_id": action["action_id"], "playbook_id": action["playbook_id"],
                 "step_number": action["step_number"], "status": action["status"],
                 "minutes_in_status": action["minutes_in_status"]}
        recipient_id = action["assigned_user_id"] or action["created_by"]
        if recipient_id is None:
            result["skipped"].append({**brief, "reason": "no assignee and no playbook creator"})
            continue
        if already_alerted(action):
            result["skipped"].append({**brief, "reason": "already alerted for this status"})
            continue
        try:
            notification = send_notification(build_payload(action, recipient_id))
        except APIError as error:
            _record_alert(action, recipient_id, None, ALERT_FAILED, error.message)
            result["failed"].append({**brief, "recipient_id": recipient_id, "error": error.message,
                                     "error_status": error.status_code})
            continue
        _record_alert(action, recipient_id, notification.get("notification_id"), ALERT_SENT)
        result["sent"].append({**brief, "recipient_id": recipient_id,
                               "notification_id": notification.get("notification_id")})
    return result


def alert_history():
    """Every alert ever sent or attempted, newest first."""
    ensure_tables()
    rows = get_db().execute("SELECT * FROM workflow_alerts ORDER BY alert_id DESC").fetchall()
    return [dict(row) for row in rows]
