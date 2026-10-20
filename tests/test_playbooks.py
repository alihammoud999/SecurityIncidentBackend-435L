"""Tests for Service 9: Security Playbook and Response Automation."""

import pytest

from database import get_db

# Seeded user ids (seed.py inserts them in this order).
ADMIN, ANALYST, EMPLOYEE, AUDITOR = 1, 2, 3, 4

PHISHING = {
    "playbook_name": "Phishing Response",
    "description": "Steps to contain and remediate a phishing attack",
    "incident_category": "Phishing attack",
    "severity_level": "High",
}


def _create(client, headers, **changes):
    return client.post("/playbooks", headers=headers, json={**PHISHING, **changes})


def _add_step(client, headers, step, playbook_id=1, **extra):
    return client.post(f"/playbooks/{playbook_id}/actions", headers=headers,
                       json={"action_description": f"Step {step} action", "step_number": step, **extra})


def _status(client, headers, action_id, status, **extra):
    return client.put(f"/actions/{action_id}/status", headers=headers, json={"status": status, **extra})


def _actions(app):
    with app.app_context():
        return [row[0] for row in get_db().execute("SELECT action FROM logs")]


def test_create_playbook(client, app, login):
    response = _create(client, login("admin"))
    body = response.get_json()["data"]
    assert response.status_code == 201
    assert body["created_by"] == ADMIN and body["actions"] == [] and body["total_actions"] == 0
    assert response.headers["X-Developed-By"] == "Taha Ramadan"
    assert "PLAYBOOK_CREATED" in _actions(app)


def test_create_playbook_with_initial_actions(client, login):
    response = _create(client, login("admin"), actions=["Block sender", "Reset passwords", "Notify users"])
    steps = response.get_json()["data"]["actions"]
    assert [(s["step_number"], s["action_description"], s["status"]) for s in steps] == [
        (1, "Block sender", "Pending"), (2, "Reset passwords", "Pending"), (3, "Notify users", "Pending")]


@pytest.mark.parametrize("role", ["analyst", "auditor", "employee"])
def test_only_admin_can_create(client, login, role):
    assert _create(client, login(role)).status_code == 403


@pytest.mark.parametrize("changes, status, message_part", [
    ({"severity_level": "Severe"}, 400, "Invalid severity_level"),
    ({"incident_category": " "}, 400, "Missing"),
    ({"actions": []}, 400, "non-empty list"),
    ({"actions": ["ok", 5]}, 400, "actions[1]"),
    ({"created_by": 2}, 400, "Unexpected"),
])
def test_create_validation(client, login, changes, status, message_part):
    response = _create(client, login("admin"), **changes)
    assert response.status_code == status
    assert message_part in response.get_json()["message"]


def test_duplicate_name(client, login):
    admin = login("admin")
    _create(client, admin)
    assert _create(client, admin, playbook_name="phishing response").status_code == 409


def test_get_all_and_specific(client, login):
    admin = login("admin")
    _create(client, admin, actions=["a", "b"])
    _create(client, admin, playbook_name="Malware Containment", incident_category="Malware infection")
    for role in ("admin", "analyst", "auditor"):
        response = client.get("/playbooks", headers=login(role))
        assert response.status_code == 200 and len(response.get_json()["data"]) == 2
    assert response.get_json()["data"][0]["total_actions"] == 2
    assert client.get("/playbooks", headers=login("employee")).status_code == 403

    playbook = client.get("/playbooks/1", headers=login("auditor")).get_json()["data"]
    assert [a["step_number"] for a in playbook["actions"]] == [1, 2]
    missing = client.get("/playbooks/99", headers=admin)
    assert missing.status_code == 404
    assert missing.get_json() == {"status": "error", "message": "Playbook with id 99 not found"}


def test_add_actions_in_order(client, login):
    admin = login("admin")
    _create(client, admin)
    assert _add_step(client, admin, 1).status_code == 201
    response = _add_step(client, login("analyst"), 2, assigned_user_id=ANALYST)
    assert response.status_code == 201 and response.get_json()["data"]["assigned_user_id"] == ANALYST
    assert _add_step(client, admin, 2).status_code == 409                      # duplicate step
    gap = _add_step(client, admin, 5)
    assert gap.status_code == 400 and "next step of playbook 1 is 3" in gap.get_json()["message"]
    assert _add_step(client, admin, 3, playbook_id=99).status_code == 404
    assert _add_step(client, login("auditor"), 3).status_code == 403
    employee = _add_step(client, admin, 3, assigned_user_id=EMPLOYEE)
    assert employee.status_code == 400 and "analysts or administrators" in employee.get_json()["message"]
    assert _add_step(client, admin, 3, assigned_user_id=99).status_code == 404
    assert _add_step(client, admin, 0).status_code == 400


def test_workflow_progression(client, app, login):
    admin, analyst = login("admin"), login("analyst")
    _create(client, admin, actions=["Isolate host", "Collect evidence"])

    blocked = _status(client, analyst, 2, "In Progress")
    assert blocked.status_code == 400 and "before step(s) 1" in blocked.get_json()["message"]
    assert _status(client, analyst, 1, "Completed").status_code == 400          # cannot skip In Progress

    started = _status(client, analyst, 1, "In Progress").get_json()["data"]
    assert started["status"] == "In Progress" and started["assigned_user_id"] == ANALYST
    done = _status(client, analyst, 1, "Completed").get_json()["data"]
    assert done["status"] == "Completed" and done["completion_date"] is not None

    locked = _status(client, admin, 1, "Pending")
    assert locked.status_code == 400 and "already Completed" in locked.get_json()["message"]
    assert _status(client, analyst, 2, "In Progress").status_code == 200
    assert client.get("/playbooks/1", headers=admin).get_json()["data"]["completed_actions"] == 1
    assert "RESPONSE_ACTION_UPDATED" in _actions(app)


def test_update_action_validation(client, login):
    admin, analyst = login("admin"), login("analyst")
    _create(client, admin, actions=["Isolate host", "Collect evidence"])
    early = client.put("/actions/1/status", headers=admin, json={"completion_date": "2026-10-20"})
    assert early.status_code == 400 and "completion_date" in early.get_json()["message"]
    assert client.put("/actions/1/status", headers=admin, json={"assigned_user_id": AUDITOR}).status_code == 400
    assert client.put("/actions/1/status", headers=admin, json={"step_number": 3}).status_code == 400
    assert _status(client, admin, 1, "Done").status_code == 400
    assert _status(client, admin, 99, "In Progress").status_code == 404
    assert _status(client, login("auditor"), 1, "In Progress").status_code == 403

    assert client.put("/actions/2/status", headers=admin, json={"assigned_user_id": ADMIN}).status_code == 200
    other = client.put("/actions/2/status", headers=analyst, json={"assigned_user_id": ANALYST})
    assert other.status_code == 403                                             # assigned to the admin

    _status(client, admin, 1, "In Progress")
    response = _status(client, admin, 1, "Completed", completion_date="2026-10-20T10:00:00Z")
    assert response.get_json()["data"]["completion_date"] == "2026-10-20T10:00:00Z"


def test_delete_playbook_removes_actions(client, app, login):
    _create(client, login("admin"), actions=["a", "b", "c"])
    assert client.delete("/playbooks/1", headers=login("analyst")).status_code == 403
    assert client.delete("/playbooks/1", headers=login("auditor")).status_code == 403
    admin = login("admin")
    response = client.delete("/playbooks/1", headers=admin)
    assert response.status_code == 200 and "3 action(s)" in response.get_json()["message"]
    assert client.delete("/playbooks/1", headers=admin).status_code == 404
    with app.app_context():
        assert get_db().execute("SELECT COUNT(*) FROM response_actions").fetchone()[0] == 0
    assert "PLAYBOOK_DELETED" in _actions(app)
