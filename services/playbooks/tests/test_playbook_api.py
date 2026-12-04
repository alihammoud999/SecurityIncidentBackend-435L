"""API tests of Service 9: Security Playbook and Response Automation (Taha Ramadan, Sprint 2)."""

import pytest

from common.constants import ActionStatus
from common.errors import ValidationError
from common.validators import validate_transition
from services.playbooks.routes import validate_initial_actions
from services.playbooks.tests.conftest import ADMIN_ID, ANALYST_ID, EMPLOYEE_ID

BIG_ID = 99999999999999999999


def _status(client, headers, action_id, status, **extra):
    return client.put(f"/actions/{action_id}/status", headers=headers, json={"status": status, **extra})


def _add_step(client, headers, playbook_id, step, **extra):
    return client.post(f"/playbooks/{playbook_id}/actions", headers=headers,
                       json={"action_description": f"Step {step}", "step_number": step, **extra})


# --- Validators (pytest.raises) ----------------------------------------------

@pytest.mark.parametrize("value, message", [
    ([], "non-empty list"), ("Block sender", "non-empty list"), (None, "non-empty list"),
    (["ok"] * 51, "at most 50"), (["ok", "  "], "actions\\[1\\]"), (["x" * 501], "500"),
])
def test_initial_actions_validation(value, message):
    with pytest.raises(ValidationError, match=message):
        validate_initial_actions(value)


def test_fifty_initial_actions_is_the_limit():
    assert len(validate_initial_actions(["step"] * 50)) == 50


@pytest.mark.parametrize("current, new", [("Pending", "Completed"), ("Completed", "Pending"),
                                          ("In Progress", "Pending")])
def test_action_lifecycle_rejects_skips_and_going_back(current, new):
    with pytest.raises(ValidationError, match="Invalid status transition"):
        validate_transition(current, new, ActionStatus.LIFECYCLE)


# --- Create and read ----------------------------------------------------------

def test_create_with_steps(playbook):
    assert playbook["created_by"] == ADMIN_ID
    assert [(a["step_number"], a["status"]) for a in playbook["actions"]] == [(1, "Pending"), (2, "Pending"),
                                                                            (3, "Pending")]


@pytest.mark.parametrize("field", ["playbook_name", "description", "incident_category", "severity_level"])
def test_required_fields(client, auth, payload, field):
    body = {k: v for k, v in payload.items() if k != field}
    response = client.post("/playbooks", headers=auth("admin"), json=body)
    assert response.status_code == 400 and field in response.get_json()["message"]


@pytest.mark.parametrize("changes", [{"severity_level": "Extreme"}, {"playbook_name": "n" * 151},
                                     {"actions": "not a list"}, {"owner": "me"}])
def test_invalid_playbook_returns_400(client, auth, payload, changes):
    assert client.post("/playbooks", headers=auth("admin"), json={**payload, **changes}).status_code == 400


def test_duplicate_name_is_case_insensitive(client, auth, playbook, payload):
    response = client.post("/playbooks", headers=auth("admin"),
                           json={**payload, "playbook_name": payload["playbook_name"].upper()})
    assert response.status_code == 409


@pytest.mark.parametrize("role", ["analyst", "employee", "auditor"])
def test_only_admin_creates(client, auth, payload, role):
    assert client.post("/playbooks", headers=auth(role), json=payload).status_code == 403


def test_list_shows_progress(client, auth, playbook):
    data = client.get("/playbooks", headers=auth("auditor")).get_json()["data"]
    assert (data[0]["total_actions"], data[0]["completed_actions"]) == (3, 0)


def test_employee_cannot_read_playbooks(client, auth, playbook):
    assert client.get(f"/playbooks/{playbook['playbook_id']}", headers=auth("employee")).status_code == 403


@pytest.mark.parametrize("playbook_id", [9999, BIG_ID])
def test_missing_playbook_returns_404(client, auth, playbook_id):
    assert client.get(f"/playbooks/{playbook_id}", headers=auth("admin")).status_code == 404


# --- Steps -------------------------------------------------------------------

def test_steps_must_be_added_in_order(client, auth, playbook):
    pid, headers = playbook["playbook_id"], auth("analyst")
    assert _add_step(client, headers, pid, 2).status_code == 409   # step 2 exists
    assert _add_step(client, headers, pid, 5).status_code == 400   # gap: next step is 4
    assert _add_step(client, headers, pid, 4).status_code == 201


@pytest.mark.parametrize("assignee, status", [(EMPLOYEE_ID, 400), (999, 404), (ANALYST_ID, 201), (0, 400)])
def test_assignee_must_be_a_responder(client, auth, playbook, assignee, status):
    response = _add_step(client, auth("admin"), playbook["playbook_id"], 4, assigned_user_id=assignee)
    assert response.status_code == status


def test_add_step_to_missing_playbook(client, auth):
    assert _add_step(client, auth("admin"), 4040, 1).status_code == 404


# --- Status workflow -------------------------------------------------------------

def test_steps_run_in_order_and_lock_when_completed(client, auth, playbook):
    first, second = (a["action_id"] for a in playbook["actions"][:2])
    analyst = auth("analyst")
    blocked = _status(client, analyst, second, "In Progress")
    assert blocked.status_code == 400 and "cannot start before step(s) 1" in blocked.get_json()["message"]

    started = _status(client, analyst, first, "In Progress").get_json()["data"]
    assert started["assigned_user_id"] == ANALYST_ID          # auto-assigned to whoever starts it
    done = _status(client, analyst, first, "Completed").get_json()["data"]
    assert done["completion_date"]
    assert _status(client, analyst, first, "Completed").status_code == 400   # locked
    assert _status(client, analyst, second, "In Progress").status_code == 200


def test_analyst_cannot_touch_someone_elses_step(client, auth, playbook):
    first = playbook["actions"][0]["action_id"]
    _status(client, auth("admin"), first, "In Progress")            # assigned to admin
    assert _status(client, auth("analyst"), first, "Completed").status_code == 403


def test_completion_date_only_for_completed(client, auth, playbook):
    first = playbook["actions"][0]["action_id"]
    response = client.put(f"/actions/{first}/status", headers=auth("admin"), json={"completion_date": "2026-12-01"})
    assert response.status_code == 400


def test_unknown_action_returns_404(client, auth):
    assert _status(client, auth("admin"), 31337, "In Progress").status_code == 404


# --- Delete -------------------------------------------------------------------

def test_delete_removes_steps(client, auth, playbook, audit_actions):
    pid = playbook["playbook_id"]
    assert client.delete(f"/playbooks/{pid}", headers=auth("analyst")).status_code == 403
    response = client.delete(f"/playbooks/{pid}", headers=auth("admin"))
    assert response.status_code == 200 and "3 action(s)" in response.get_json()["message"]
    assert client.delete(f"/playbooks/{pid}", headers=auth("admin")).status_code == 404
    assert "PLAYBOOK_DELETED" in audit_actions()
