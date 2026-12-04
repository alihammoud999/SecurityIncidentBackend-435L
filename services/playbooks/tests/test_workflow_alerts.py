"""Enhancement tests: Incomplete Workflow Alerts (Playbooks -> Notification service)."""

from datetime import datetime, timedelta, timezone

import pytest

from database import get_db
from services.playbooks.tests.conftest import ADMIN_ID, ANALYST_ID


def _scan(client, headers, minutes=0):
    return client.post("/playbooks/workflow-alerts", headers=headers, json={"stale_after_minutes": minutes})


def _start_first_step(client, auth, playbook, role="analyst"):
    action_id = playbook["actions"][0]["action_id"]
    response = client.put(f"/actions/{action_id}/status", headers=auth(role), json={"status": "In Progress"})
    assert response.status_code == 200
    return action_id


def _age_history(app, minutes):
    """Pretend every status change happened ``minutes`` ago."""
    when = (datetime.now(timezone.utc) - timedelta(minutes=minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    with app.app_context():
        get_db().execute("UPDATE action_status_history SET changed_at = ?", (when,))
        get_db().commit()


def test_status_changes_are_recorded(app, client, auth, playbook):
    action_id = _start_first_step(client, auth, playbook)
    with app.app_context():
        rows = get_db().execute("SELECT status FROM action_status_history WHERE action_id = ? ORDER BY history_id",
                                (action_id,)).fetchall()
    assert [row[0] for row in rows] == ["Pending", "In Progress"]


def test_playbook_not_started_is_not_alerted(client, auth, playbook, sent_notifications):
    body = _scan(client, auth("admin")).get_json()
    assert body["data"]["checked"] == 0 and sent_notifications == []


def test_stalled_steps_alert_assignee_or_creator(client, auth, playbook, sent_notifications, audit_actions):
    _start_first_step(client, auth, playbook)
    response = _scan(client, auth("admin"))
    data = response.get_json()["data"]
    assert response.status_code == 200
    assert data["checked"] == 3 and len(data["sent"]) == 3
    # step 1 is assigned to the analyst who started it; steps 2-3 have no assignee -> playbook creator
    assert [n["user_id"] for n in sent_notifications] == [ANALYST_ID, ADMIN_ID, ADMIN_ID]
    assert sent_notifications[0]["notification_type"] == "Security Alert"
    assert sent_notifications[0]["severity_level"] == "High"
    assert "In Progress" in sent_notifications[0]["message"]
    assert "WORKFLOW_ALERT_SCAN" in audit_actions()


def test_same_status_is_alerted_only_once(client, auth, playbook, sent_notifications):
    _start_first_step(client, auth, playbook)
    _scan(client, auth("admin"))
    second = _scan(client, auth("admin")).get_json()["data"]
    assert second["sent"] == [] and len(second["skipped"]) == 3
    assert second["skipped"][0]["reason"] == "already alerted for this status"


def test_new_status_is_alerted_again(client, auth, playbook, sent_notifications):
    action_id = _start_first_step(client, auth, playbook)
    _scan(client, auth("admin"))
    client.put(f"/actions/{action_id}/status", headers=auth("analyst"), json={"status": "Completed"})
    data = _scan(client, auth("admin")).get_json()["data"]
    assert data["checked"] == 2 and data["sent"] == []      # step 1 done; steps 2-3 already alerted


@pytest.mark.parametrize("age, threshold, alerted", [(59, 60, 0), (60, 60, 3), (600, 60, 3), (5, 0, 3)])
def test_threshold_boundary(app, client, auth, playbook, sent_notifications, age, threshold, alerted):
    _start_first_step(client, auth, playbook)
    _age_history(app, age)
    data = _scan(client, auth("admin"), threshold).get_json()["data"]
    assert len(data["sent"]) == alerted


@pytest.mark.parametrize("body", [{"stale_after_minutes": -1}, {"stale_after_minutes": 10081},
                                  {"stale_after_minutes": "60"}, {"stale_after_minutes": True},
                                  {"minutes": 5}])
def test_invalid_threshold_returns_400(client, auth, body):
    assert client.post("/playbooks/workflow-alerts", headers=auth("admin"), json=body).status_code == 400


def test_default_threshold_without_body(client, auth, playbook, sent_notifications):
    _start_first_step(client, auth, playbook)
    response = client.post("/playbooks/workflow-alerts", headers=auth("admin"))
    assert response.status_code == 200 and response.get_json()["data"]["sent"] == []   # nothing is 60 min old


@pytest.mark.parametrize("role", ["analyst", "auditor", "employee"])
def test_only_admin_runs_scan(client, auth, role):
    assert _scan(client, auth(role)).status_code == 403


def test_notification_service_down_gives_503_then_retries(client, auth, playbook, monkeypatch):
    _start_first_step(client, auth, playbook)
    monkeypatch.setenv("NOTIFICATIONS_URL", "http://127.0.0.1:9")   # real sender, nothing listens on port 9
    down = _scan(client, auth("admin"))
    assert down.status_code == 503
    assert "will be retried" in down.get_json()["message"]

    # Notification service back: the failed alerts are sent by the next scan
    recovered = []
    monkeypatch.setattr("services.playbooks.workflow_alerts.send_notification",
                        lambda payload: recovered.append(payload) or {"notification_id": len(recovered)})
    assert len(_scan(client, auth("admin")).get_json()["data"]["sent"]) == 3


def test_alert_history(client, auth, playbook, sent_notifications):
    _start_first_step(client, auth, playbook)
    _scan(client, auth("admin"))
    history = client.get("/playbooks/workflow-alerts", headers=auth("auditor")).get_json()["data"]
    assert len(history) == 3 and {h["delivery_status"] for h in history} == {"Sent"}
    assert client.get("/playbooks/workflow-alerts", headers=auth("analyst")).status_code == 403
